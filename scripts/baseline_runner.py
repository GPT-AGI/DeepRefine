import argparse
import csv
import json
import os
import sys
import time
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional

# Add project root to sys.path to allow importing agents
project_root = Path(__file__).resolve().parents[1]
sys.path.append(str(project_root))

from agents.llm_client import LLMClient

# Reuse the same output columns as batch_runner.py
CSV_HEADERS = [
    "filename",
    "tool",
    "swc",
    "contract",
    "function",
    "ground_truth",
    "llm_result_final",
    "llm_result",
]

# Base directories (cleaned dataset and output)
CLEAN_BASE_DIR = os.getenv("CLEAN_BASE_DIR", str(project_root / "data" / "Dapp_ToolResult_Clean"))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", str(project_root / "output"))
SWC_SUMMARY_CSV = os.getenv("SWC_SUMMARY_CSV", str(project_root / "data" / "swc_summary.csv"))
SOL_SOURCE_PREFIX = os.getenv("SOL_SOURCE_PREFIX", str(project_root / "data" / "GPTreduceFP"))


class FinalRequestLimiter:
    """Simple limiter for final LLM calls (concurrency + min interval)."""

    def __init__(self, max_concurrent: int = 1, min_interval: float = 1.0):
        import threading

        self.sem = threading.Semaphore(max(1, max_concurrent))
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def acquire(self):
        self.sem.acquire()
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.time()
            wait = self.min_interval - (now - self._last_ts)
            if wait > 0:
                time.sleep(wait)
            self._last_ts = time.time()

    def release(self):
        self.sem.release()


# ---------------- Helpers ----------------
class GroundTruthResolver:
    """
    Resolve ground truth by matching against swc_summary.csv.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._loaded = False
        self._warned_missing = False
        self._summary_rows: List[Dict[str, str]] = []

    @staticmethod
    def _swc_prefix(value: str) -> str:
        m = re.search(r"SWC-\d{3}-", value or "")
        return m.group(0) if m else ""

    @staticmethod
    def _clean_filename(filename: str) -> str:
        if not filename:
            return ""
        prefix = "Dapp_dataset/positive/"
        if filename.startswith(prefix):
            filename = filename[len(prefix):]
        parts = filename.split("/")
        if len(parts) > 1:
            parts = parts[:-1]
        return "/".join(parts)

    @staticmethod
    def _fn_name(value: str) -> str:
        value = (value or "").strip()
        if "(" in value:
            return value.split("(", 1)[0].strip()
        return value

    def _load_summary(self) -> None:
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
            if not os.path.exists(SWC_SUMMARY_CSV):
                if not self._warned_missing:
                    print(f"[WARN] swc_summary.csv not found at {SWC_SUMMARY_CSV}")
                    self._warned_missing = True
                self._summary_rows = []
                return
            try:
                with open(SWC_SUMMARY_CSV, "r", encoding="utf-8") as f:
                    reader = csv.DictReader(f)
                    self._summary_rows = [
                        {
                            "filePath": (row.get("filePath") or "").strip(),
                            "category": (row.get("category") or "").strip(),
                            "contract": (row.get("contract") or "").strip(),
                            "function": (row.get("function") or "").strip(),
                        }
                        for row in reader
                    ]
            except Exception as e:
                print(f"[WARN] Failed to load swc_summary.csv: {e}")
                self._summary_rows = []

    def get_ground_truth(
        self,
        filename: str,
        swc: str,
        contract: str,
        function: str,
    ) -> str:
        self._load_summary()

        filename_clean = self._clean_filename(filename)
        swc_prefix = self._swc_prefix(swc)
        contract = (contract or "").strip()
        function = self._fn_name(function)

        if not filename_clean or not swc_prefix:
            return "FP"

        for row in self._summary_rows:
            file_path = row["filePath"]
            if filename_clean not in file_path:
                continue
            if row["contract"] != contract:
                continue
            row_func = self._fn_name(row["function"])
            if row_func != function:
                continue
            if self._swc_prefix(row["category"]) != swc_prefix:
                continue
            return "TP"

        return "FP"


def derive_sol_path_from_filename(filename: str) -> str:
    marker = "DAppSCAN-source/contracts"
    idx = filename.find(marker)
    if idx == -1:
        raise ValueError(f"Cannot locate '{marker}' in filename: {filename}")
    rel_path = filename[idx:]
    sol_path = os.path.join(SOL_SOURCE_PREFIX, rel_path)
    return sol_path


def collect_clean_files(tool: str, limit: int = 0) -> List[str]:
    tool_dir = os.path.join(CLEAN_BASE_DIR, tool)
    if not os.path.isdir(tool_dir):
        raise FileNotFoundError(f"Tool directory not found: {tool_dir}")
    json_files = []
    for root, _, files in os.walk(tool_dir):
        for f in files:
            if f.endswith(".json"):
                json_files.append(os.path.join(root, f))
    json_files.sort()
    if limit > 0:
        json_files = json_files[:limit]
    return json_files


def has_tp_ground_truth(file_path: str, resolver: GroundTruthResolver) -> bool:
    """Check if a cleaned JSON file contains any findings with TP ground truth."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return False

    findings = data.get("findings", [])
    for finding in findings:
        filename = finding.get("filename", "")
        swc = finding.get("swc", "Unknown")
        contract = finding.get("contract", "")
        function = finding.get("function", "")

        gt = resolver.get_ground_truth(
            filename=filename,
            swc=swc,
            contract=contract,
            function=function,
        )
        if gt == "TP":
            return True

    return False


def write_rows_to_csv(csv_path: str, rows: List[Dict]) -> None:
    file_exists = os.path.exists(csv_path)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)
        if not file_exists:
            writer.writeheader()
        for row in rows:
            writer.writerow(row)


# ---------------- LLM Prompt ----------------
SYSTEM_PROMPT = """Directly Judge for each finding is True or False. Do not output any extra thoughts or additional content.
Return ONLY a JSON array. Length must equal input findings length and preserve order.
Each element must be:
{
  "contract": "<contract name>",
  "function": "<function name or signature>",
  "result": "True" or "False"
}"""


def build_user_prompt(swc: str, source_code: str, findings: List[Dict]) -> str:
    findings_json = json.dumps(findings, indent=2, ensure_ascii=False)
    return (
        f"SWC type: {swc}\n"
        f"Findings:\n```json\n{findings_json}\n```\n"
        f"Source Code:\n```solidity\n{source_code}\n```"
    )


# ---------------- Core per-file processing ----------------
def process_file(
    tool: str,
    file_path: str,
    api_key: str,
    resolver: GroundTruthResolver,
    model: str,
    limiter: FinalRequestLimiter,
) -> List[Dict]:
    t_start = time.time()
    print(f"[BASELINE] Start {file_path}")
    # Load cleaned findings
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[WARN] Failed to read {file_path}: {e}")
        return []

    findings = data.get("findings", [])
    metadata = data.get("metadata", {})
    original_file = metadata.get("original_file")

    if not findings:
        return []

    first = findings[0]
    swc = first.get("swc") or first.get("name") or "Unknown"
    filename = first.get("filename", "")

    # Derive sol path and load source code
    try:
        sol_path = derive_sol_path_from_filename(filename)
    except Exception as e:
        print(f"[WARN] {e} (file: {file_path})")
        return []
    if not os.path.exists(sol_path):
        print(f"[WARN] Derived .sol not found: {sol_path} (from {file_path})")
        return []
    try:
        with open(sol_path, "r", encoding="utf-8") as f:
            source_code = f.read()
    except Exception as e:
        print(f"[WARN] Failed to read sol file {sol_path}: {e}")
        return []

    user_prompt = build_user_prompt(swc, source_code, findings)

    client = LLMClient(api_key=api_key, model=model, mock_mode=False, temperature=0)

    try:
        limiter.acquire()
        resp = client.chat_completion([
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ])
        content = resp.get("content", "").strip()
        if content.startswith("```json"):
            content = content.strip("```json").strip("```")
        elif content.startswith("```"):
            content = content.strip("```")
        verdicts = json.loads(content)
    except Exception as e:
        err = f"LLM error: {e}"
        print(f"[WARN] {err} for {file_path}")
        verdicts = []
    finally:
        try:
            limiter.release()
        except Exception:
            pass

    rows = []
    for idx, finding in enumerate(findings):
        contract = finding.get("contract", "")
        function = finding.get("function", "")
        swc_local = finding.get("swc", swc)
        filename_local = finding.get("filename", "")
        gt = resolver.get_ground_truth(
            filename=filename_local,
            swc=swc_local,
            contract=contract,
            function=function,
        )

        if isinstance(verdicts, list) and idx < len(verdicts) and isinstance(verdicts[idx], dict):
            v = verdicts[idx]
            result_final = v.get("result", "UNKNOWN")
            llm_obj = v
        else:
            result_final = "ERROR"
            llm_obj = {"result": "ERROR", "reason": "No structured verdict"}

        row = {
            "filename": filename_local,
            "tool": tool,
            "swc": swc_local,
            "contract": contract,
            "function": function,
            "ground_truth": gt,
            "llm_result_final": result_final,
            "llm_result": json.dumps(llm_obj, ensure_ascii=False),
        }
        rows.append(row)

    print(f"[BASELINE] Done {file_path} in {time.time() - t_start:.1f}s (findings={len(findings)})")
    return rows


# ---------------- Main ----------------
def main():
    parser = argparse.ArgumentParser(description="Baseline Batch Runner (direct LLM, no tools)")
    parser.add_argument("--tool", required=True, help="Tool directory under cleaned dataset (e.g., slither, mythril)")
    parser.add_argument("--limit", type=int, default=0, help="Optional limit of JSON files")
    parser.add_argument("--workers", type=int, default=16, help="Concurrent worker threads")
    parser.add_argument("--model", default="openai/gpt-5", help="LLM model to use (default: openai/gpt-5-mini)")
    parser.add_argument("--output", help="Custom output CSV path")
    parser.add_argument("--final-max-concurrent", type=int, default=16, help="Max concurrent final LLM calls (default: 2)")
    parser.add_argument("--final-min-interval", type=float, default=1.0, help="Min interval (seconds) between final LLM calls (default: 1.0)")
    parser.add_argument("--only-tp", action="store_true", help="Only process files that contain TP ground truth findings (for testing)")
    args = parser.parse_args()

    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        print("[ERROR] OPENROUTER_API_KEY not set.")
        return

    try:
        files = collect_clean_files(args.tool, args.limit)
    except FileNotFoundError as e:
        print(f"[ERROR] {e}")
        return

    if args.only_tp:
        original_count = len(files)
        resolver_tp = GroundTruthResolver()
        files = [f for f in files if has_tp_ground_truth(f, resolver_tp)]
        print(f"[INFO] only-tp enabled: {len(files)}/{original_count} files remain")

    if not files:
        print(f"[INFO] No files found for tool {args.tool}")
        return

    if args.output:
        output_csv = args.output
    else:
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        output_csv = os.path.join(
            OUTPUT_DIR,
            f"workflow_queue_{args.tool}_baseline_{Path(__file__).stem}_{os.getpid()}.csv"
        )

    resolver = GroundTruthResolver()
    limiter = FinalRequestLimiter(
        max_concurrent=args.final_max_concurrent,
        min_interval=args.final_min_interval,
    )
    total_rows = 0

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = {
            executor.submit(process_file, args.tool, f, api_key, resolver, args.model, limiter): f
            for f in files
        }
        completed = 0
        total = len(futures)
        for future in as_completed(futures):
            file_path = futures[future]
            try:
                rows = future.result()
                if rows:
                    write_rows_to_csv(output_csv, rows)
                    total_rows += len(rows)
            except Exception as e:
                print(f"[WARN] Processing failed for {file_path}: {e}")
            finally:
                completed += 1
                if completed % 10 == 0 or completed == total:
                    print(f"[BASELINE] Progress: {completed}/{total} files completed")

    print("\n=== BASELINE SUMMARY ===")
    print(f"Tool: {args.tool}")
    print(f"Files processed: {len(files)}")
    print(f"Total findings evaluated: {total_rows}")
    print(f"CSV output: {output_csv}")


if __name__ == "__main__":
    main()


