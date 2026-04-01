import argparse
import csv
import datetime
import json
import os
import sys
import threading
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional

# Add project root to sys.path to allow importing core and agents
project_root = Path(__file__).resolve().parents[1]
sys.path.append(str(project_root))

# === Configuration ===
# Use environment variables for paths to avoid hardcoding absolute paths
CLEAN_BASE_DIR = os.getenv("CLEAN_BASE_DIR", str(project_root / "data" / "Dapp_ToolResult_Clean"))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", str(project_root / "output"))
DEFAULT_MAX_WORKERS = 16
SWC_SUMMARY_CSV = os.getenv("SWC_SUMMARY_CSV", str(project_root / "data" / "swc_summary.csv"))
SOL_SOURCE_PREFIX = os.getenv("SOL_SOURCE_PREFIX", str(project_root / "data" / "GPTreduceFP"))

CSV_HEADERS = [
    "filename",
    "tool",
    "swc",
    "contract",
    "function",
    "ground_truth",
    "llm_result_final",
    "llm_result"
]


class GroundTruthResolver:
    """
    Resolve ground truth by matching against swc_summary.csv.
    Match rules:
      - filename: clean by removing prefix "Dapp_dataset/positive/" and the trailing .sol component
      - swc: match on SWC prefix (e.g., SWC-131-)
      - contract: exact match
      - function: exact match
      - filePath in summary must contain the cleaned filename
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
        """
        Remove leading 'Dapp_dataset/positive/' (if present) and trailing file name.
        Return the parent path as string.
        """
        if not filename:
            return ""
        prefix = "Dapp_dataset/positive/"
        if filename.startswith(prefix):
            filename = filename[len(prefix):]
        # drop last component
        parts = filename.split("/")
        if len(parts) > 1:
            parts = parts[:-1]
        return "/".join(parts)

    @staticmethod
    def _fn_name(value: str) -> str:
        """Extract bare function name (strip signature if present)."""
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


def has_swc_findings(file_path: str, swc_filter: str) -> bool:
    """Check if a cleaned JSON file contains any findings with the specified SWC number."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return False

    findings = data.get("findings", [])
    for finding in findings:
        swc = finding.get("swc", "")
        # Extract SWC number (e.g., "131" from "SWC-131-xxx")
        swc_match = re.search(r'SWC-(\d{3})', swc)
        if swc_match and swc_match.group(1) == swc_filter:
            return True

    return False

def collect_clean_files(tool: str, limit: int = 0, only_tp: bool = False, swc_filter: str = "") -> List[str]:
    tool_dir = os.path.join(CLEAN_BASE_DIR, tool)
    if not os.path.isdir(tool_dir):
        raise FileNotFoundError(f"Tool directory not found: {tool_dir}")

    json_files = []
    for root, _, files in os.walk(tool_dir):
        for file in files:
            if file.endswith(".json"):
                json_files.append(os.path.join(root, file))

    json_files.sort()

    # Filter for TP files if requested
    if only_tp:
        print(f"[INFO] Filtering for files with TP ground truth...")
        original_count = len(json_files)
        resolver = GroundTruthResolver()
        json_files = [f for f in json_files if has_tp_ground_truth(f, resolver)]
        print(f"[INFO] Found {len(json_files)} TP files out of {original_count} total files")

    # Filter for SWC if requested
    if swc_filter:
        print(f"[INFO] Filtering for files with SWC-{swc_filter} findings...")
        original_count = len(json_files)
        json_files = [f for f in json_files if has_swc_findings(f, swc_filter)]
        print(f"[INFO] Found {len(json_files)} SWC-{swc_filter} files out of {original_count} total files")

    if limit > 0:
        json_files = json_files[:limit]

    return json_files


def derive_sol_path_from_filename(filename: str) -> str:
    """
    Derive local .sol path from the `filename` field in cleaned findings.

    Example:
      filename:
        Dapp_dataset/positive/DAppSCAN-source/contracts/...
      local path:
        {SOL_SOURCE_PREFIX}/DAppSCAN-source/contracts/...
    """
    marker = "DAppSCAN-source/contracts"
    idx = filename.find(marker)
    if idx == -1:
        raise ValueError(f"Cannot locate '{marker}' in filename: {filename}")

    rel_path = filename[idx:]  # DAppSCAN-source/contracts/...
    sol_path = os.path.join(SOL_SOURCE_PREFIX, rel_path)
    return sol_path


def process_clean_file(file_path: str, tool: str, resolver: GroundTruthResolver) -> List[Dict]:
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[WARN] Failed to read {file_path}: {e}")
        return []

    findings = data.get("findings", [])
    rows = []
    for finding in findings:
        filename = finding.get("filename", "")
        swc = finding.get("swc", "Unknown")
        contract = finding.get("contract", "")
        function = finding.get("function", "")

        ground_truth = resolver.get_ground_truth(
            filename=filename,
            swc=swc,
            contract=contract,
            function=function,
        )

        row = {
            "filename": filename,
            "tool": tool,
            "swc": swc,
            "contract": contract,
            "function": function,
            "ground_truth": ground_truth,
            "llm_result_final": "PENDING",
            "llm_result": "PENDING"
        }
        rows.append(row)

    return rows


def write_rows_to_csv(csv_path: str, rows: List[Dict]) -> None:
    file_exists = os.path.exists(csv_path)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)
        if not file_exists:
            writer.writeheader()
        for row in rows:
            writer.writerow(row)


def process_single_file(tool_name: str, file_path: str, resolver: GroundTruthResolver) -> int:
    rows = process_clean_file(file_path, tool_name, resolver)
    if rows:
        write_rows_to_csv(process_single_file.output_csv, rows)
    return len(rows)


def run_llm_on_clean_file(
    tool_name: str,
    file_path: str,
    resolver: GroundTruthResolver,
    api_key: str,
    log_root: str,
    subagent_max_concurrent: int = 8,
    final_max_concurrent: int = 1,
    final_min_interval: float = 1.0,
    ablation_mode: str = None,
) -> int:
    """
    Run the full analyze_case + LLM workflow on ONE cleaned JSON file,
    and write LLM verdicts into the CSV's llm_result field.
    """

    # Load cleaned JSON
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[WARN] Failed to read {file_path}: {e}")
        return 0

    findings = data.get("findings", [])

    if not findings:
        return 0

    first = findings[0]
    swc = first.get("swc") or first.get("name") or "Unknown_Vulnerability"
    filename = first.get("filename", "")

    # Derive .sol path
    try:
        sol_path = derive_sol_path_from_filename(filename)
    except ValueError as e:
        print(f"[WARN] {e} (file: {file_path})")
        return 0

    if not os.path.exists(sol_path):
        print(f"[WARN] Derived .sol file not found: {sol_path} (from {file_path})")
        return 0

    # Lazy import to avoid circular deps if any
    from core.audit_workflow import analyze_case

    # Prepare log dir for this file
    rel_name = os.path.splitext(os.path.basename(file_path))[0]
    case_id_base = f"{tool_name}_{rel_name}"
    file_log_dir = os.path.join(log_root, case_id_base)
    os.makedirs(file_log_dir, exist_ok=True)

    results = analyze_case(
        case_id_base=case_id_base,
        json_path=file_path,
        sol_path=sol_path,
        dasp_category=swc,
        log_dir=file_log_dir,
        api_key=api_key,
        active_tools=["tool1", "tool2"],  # 可按需调整
        subagent_max_concurrent=subagent_max_concurrent,
        final_max_concurrent=final_max_concurrent,
        final_min_interval=final_min_interval,
        ablation_mode=ablation_mode
    )

    if not isinstance(results, list):
        return 0

    rows: List[Dict] = []
    # 对齐 cleaned findings 与 analyze_case 返回的记录（按索引）
    for idx, finding in enumerate(findings):
        contract = finding.get("contract", "")
        function = finding.get("function", "")
        name = finding.get("name", "")
        swc_local = finding.get("swc", swc)
        filename_local = finding.get("filename", "")

        gt = resolver.get_ground_truth(
            filename=filename_local,
            swc=swc_local,
            contract=contract,
            function=function,
        )

        if idx < len(results) and isinstance(results[idx], dict):
            r = results[idx]
            llm_obj = {
                "result": r.get("verdict", "UNKNOWN"),
                "reason": r.get("reasoning", ""),
            }
            llm_final = llm_obj.get("result", "UNKNOWN")
        else:
            llm_obj = {
                "result": "ERROR",
                "reason": "No matching LLM verdict for this index.",
            }
            llm_final = llm_obj.get("result", "ERROR")

        row = {
            "filename": filename_local,
            "tool": tool_name,
            "swc": swc_local,
            "contract": contract,
            "function": function,
            "ground_truth": gt,
            "llm_result_final": llm_final,
            "llm_result": json.dumps(llm_obj, ensure_ascii=False),
        }
        rows.append(row)

    if rows:
        write_rows_to_csv(process_single_file.output_csv, rows)
    return len(rows)


def batch_process_all_tools(output_csv: str, limit: int, workers: int, swc_filter: str = "") -> None:
    base_dir = Path(CLEAN_BASE_DIR)
    if not base_dir.exists():
        print(f"[ERROR] Clean dataset directory not found: {base_dir}")
        return

    tool_dirs = sorted([d for d in base_dir.iterdir() if d.is_dir()])
    if not tool_dirs:
        print("[INFO] No tool directories found in cleaned dataset.")
        return

    resolver = GroundTruthResolver()
    total_files = 0
    total_findings = 0

    for tool_dir in tool_dirs:
        tool_name = tool_dir.name
        print(f"\n=== Processing tool: {tool_name} ===")

        try:
            files_to_process = collect_clean_files(tool_name, limit, False, swc_filter)
        except FileNotFoundError as e:
            print(f"[WARN] {e}")
            continue

        if not files_to_process:
            print(f"[INFO] No files found for tool {tool_name}")
            continue

        resolver_tool = GroundTruthResolver()
        process_single_file.output_csv = output_csv

        tool_rows = 0
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(process_single_file, tool_name, file_path, resolver_tool): file_path
                for file_path in files_to_process
            }

            for future in as_completed(futures):
                file_path = futures[future]
                try:
                    count = future.result()
                    tool_rows += count
                except Exception as exc:
                    print(f"[WARN] {file_path} generated an exception: {exc}")

        total_files += len(files_to_process)
        total_findings += tool_rows
        print(f"Tool {tool_name} summary: {len(files_to_process)} files, {tool_rows} findings")

    print("\n=== BATCH PROCESSING COMPLETE ===")
    print(f"Tools processed: {len(tool_dirs)}")
    print(f"JSON files processed: {total_files}")
    print(f"Total findings queued: {total_findings}")
    print(f"CSV output: {output_csv}")


def main():
    parser = argparse.ArgumentParser(description="Cleaned SAST Batch Runner")
    parser.add_argument("--tool", help="Process a single tool directory (e.g., slither)")
    parser.add_argument("--limit", type=int, default=0, help="Optional limit of JSON files per tool")
    parser.add_argument("--workers", type=int, default=DEFAULT_MAX_WORKERS, help="Number of worker threads")
    parser.add_argument("--output", help="Custom output CSV path")
    parser.add_argument("--batch", action="store_true", help="Process all tools under the cleaned dataset")
    parser.add_argument("--run-llm", action="store_true", help="Call analyze_case + LLM and fill llm_result instead of just queuing (for small tests)")
    parser.add_argument("--only-tp", action="store_true", help="Only process files that contain TP ground truth findings (for testing)")
    parser.add_argument("--swc-filter", help="Only process files that contain findings with the specified SWC number (e.g., 131)")
    parser.add_argument("--subagent-max-concurrent", type=int, default=16, help="Max concurrent LLM calls for sub-agents (default: 8)")
    parser.add_argument("--final-max-concurrent", type=int, default=16, help="Max concurrent final auditor LLM calls (default: 1)")
    parser.add_argument("--final-min-interval", type=float, default=1.0, help="Minimum interval (seconds) between final auditor LLM calls (default: 1.0)")
    parser.add_argument("--ablation", choices=["agent1", "agent2"], help="Ablation experiment: use only agent1/tool1 or only agent2/tool2")

    args = parser.parse_args()

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.output:
        output_csv = args.output
    else:
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        target = args.tool if args.tool else "all_tools"
        output_csv = os.path.join(OUTPUT_DIR, f"workflow_queue_{target}_{timestamp}.csv")

    process_single_file.output_csv = output_csv

    # LLM 模式只支持单工具，适合少量实验
    if args.run_llm:
        if args.batch:
            parser.error("--run-llm cannot be combined with --batch")
        if not args.tool:
            parser.error("--tool is required when --run-llm is set")

        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            print("[ERROR] OPENROUTER_API_KEY is not set. Please export it before running with --run-llm.")
            return

        tool = args.tool.strip()
        try:
            files_to_process = collect_clean_files(tool, args.limit, args.only_tp, args.swc_filter)
        except FileNotFoundError as e:
            print(f"[ERROR] {e}")
            return

        if not files_to_process:
            print(f"[INFO] No JSON files found for tool {tool}")
            return

        # 日志根目录
        log_root = os.path.join(os.getcwd(), "logs", f"llm_{tool}_{timestamp}")
        os.makedirs(log_root, exist_ok=True)

        resolver = GroundTruthResolver()
        total_rows = 0

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
            futures = {}
            for i, file_path in enumerate(files_to_process):
                futures[executor.submit(
                    run_llm_on_clean_file,
                    tool,
                    file_path,
                    resolver,
                    api_key,
                    log_root,
                    args.subagent_max_concurrent,
                    args.final_max_concurrent,
                    args.final_min_interval,
                    args.ablation,
                )] = file_path

            for future in as_completed(futures):
                file_path = futures[future]
                try:
                    count = future.result()
                    total_rows += count
                except Exception as exc:
                    print(f"[WARN] {file_path} generated an exception: {exc}")

        print("\n=== SUMMARY (LLM MODE) ===")
        print(f"Tool: {tool}")
        print(f"Files processed: {len(files_to_process)}")
        print(f"Total findings evaluated: {total_rows}")
        print(f"CSV output: {output_csv}")
        print(f"Logs root: {log_root}")
        return

    # 普通队列模式
    if args.batch:
        batch_process_all_tools(output_csv, args.limit, args.workers, args.swc_filter)
        return

    if not args.tool:
        parser.error("--tool is required when --batch is not specified and --run-llm is not set")

    tool = args.tool.strip()
    try:
        files_to_process = collect_clean_files(tool, args.limit, args.only_tp, args.swc_filter)
    except FileNotFoundError as e:
        print(f"[ERROR] {e}")
        return

    if not files_to_process:
        print(f"[INFO] No JSON files found for tool {tool}")
        return

    resolver = GroundTruthResolver()
    total_rows = 0

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = {
            executor.submit(process_single_file, tool, file_path, resolver): file_path
            for file_path in files_to_process
        }

        for future in as_completed(futures):
            file_path = futures[future]
            try:
                count = future.result()
                total_rows += count
            except Exception as exc:
                print(f"[WARN] {file_path} generated an exception: {exc}")

    print("\n=== SUMMARY ===")
    print(f"Tool: {tool}")
    print(f"Files processed: {len(files_to_process)}")
    print(f"Total findings queued: {total_rows}")
    print(f"CSV output: {output_csv}")


if __name__ == "__main__":
    main()
