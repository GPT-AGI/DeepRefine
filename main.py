import argparse
import json
import os
import sys
from pathlib import Path

# Add project root to sys.path to allow importing core and agents
project_root = Path(__file__).resolve().parent
sys.path.append(str(project_root))

from core.audit_workflow import analyze_case

# Use environment variable for solidity source base prefix
SOL_SOURCE_PREFIX = os.getenv("SOL_SOURCE_PREFIX", str(project_root / "data" / "GPTreduceFP"))

def derive_sol_path_from_filename(filename: str) -> str:
    """
    Derive local .sol path from the `filename` field in cleaned findings.

    Example:
    filename:
      Dapp_dataset/positive/DAppSCAN-source/contracts/...\n
    local path:
      {SOL_SOURCE_PREFIX}/DAppSCAN-source/contracts/...
    """
    # We only care about the DAppSCAN-source/contracts/... suffix
    marker = "DAppSCAN-source/contracts"
    idx = filename.find(marker)
    if idx == -1:
        raise ValueError(f"Cannot locate '{marker}' in filename: {filename}")

    rel_path = filename[idx:]  # e.g. DAppSCAN-source/contracts/...
    sol_path = os.path.join(SOL_SOURCE_PREFIX, rel_path)
    return sol_path


def main():
    parser = argparse.ArgumentParser(
        description="Run a single cleaned JSON through analyze_case/LLM for testing."
    )
    parser.add_argument(
        "--json",
        required=True,
        help="Path to a cleaned result JSON (from Dapp_ToolResult_Clean).",
    )
    parser.add_argument(
        "--case-id",
        default="manual_test",
        help="Base case id for logs and result ids.",
    )
    args = parser.parse_args()

    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        print("ERROR: OPENROUTER_API_KEY is not set. Please export it before running.")
        return

    json_path = args.json
    if not os.path.exists(json_path):
        print(f"ERROR: JSON file not found: {json_path}")
        return

    # Load cleaned findings JSON
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"ERROR: Failed to load JSON: {e}")
        return

    findings = data.get("findings", [])
    if not findings:
        print("No findings in this JSON. Nothing to test.")
        return

    first = findings[0]
    swc = first.get("swc") or first.get("name") or "Unknown_Vulnerability"
    filename = first.get("filename", "")

    # Derive local .sol path
    try:
        sol_path = derive_sol_path_from_filename(filename)
    except ValueError as e:
        print(f"ERROR: {e}")
        return

    if not os.path.exists(sol_path):
        print(f"ERROR: Derived .sol file not found: {sol_path}")
        return

    # Prepare a simple log directory next to this script
    base_dir = Path(os.getcwd())
    log_dir = base_dir / "logs" / "single_run"
    log_dir.mkdir(parents=True, exist_ok=True)

    print("=== Single Workflow Test ===")
    print(f"JSON file : {json_path}")
    print(f"SOL file  : {sol_path}")
    print(f"SWC/type  : {swc}")
    print(f"Log dir   : {log_dir}")

    results = analyze_case(
        case_id_base=args.case_id,
        json_path=json_path,
        sol_path=str(sol_path),
        dasp_category=swc,
        log_dir=str(log_dir),
        api_key=api_key,
        active_tools=["tool1", "tool2"],  # or [] if you want to skip sub-agents
    )

    print("\n=== LLM / Auditor Results ===")
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()


