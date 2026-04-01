import os
import sys
import json
import time
import random
import argparse
import requests
import pandas as pd
import threading
from typing import List, Dict
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add project root to sys.path
project_root = Path(__file__).resolve().parents[1]
sys.path.append(str(project_root))

from agents.llm_client import LLMClient
from core.audit_workflow import analyze_case, DEFAULT_SUB_AGENT_MODEL, DEFAULT_FINAL_VERDICT_MODEL
import scripts.baseline_runner as baseline_runner

# --- Constants & Pricing ---
MAIN_MODEL_PRICE_IN = 1.25 / 1_000_000  # $1.25/M
MAIN_MODEL_PRICE_OUT = 10.00 / 1_000_000  # $10.00/M
SUB_AGENT_PRICE_IN = 0.25 / 1_000_000    # $0.25/M
SUB_AGENT_PRICE_OUT = 2.00 / 1_000_000    # $2.00/M

CLEAN_BASE_DIR = os.getenv("CLEAN_BASE_DIR", str(project_root / "data" / "Dapp_ToolResult_Clean"))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", str(project_root / "output" / "cost_analysis"))
os.makedirs(OUTPUT_DIR, exist_ok=True)

# --- Global Tracker ---
class GlobalTracker:
    def __init__(self):
        self.stats = [] # List of {mode, filename, in_tokens, out_tokens, duration, cost, type, findings_count}
        self._lock = threading.Lock()

    def add(self, mode, filename, in_tokens, out_tokens, duration, call_type, findings_count):
        if call_type == "main":
            cost = (in_tokens * MAIN_MODEL_PRICE_IN) + (out_tokens * MAIN_MODEL_PRICE_OUT)
        else:
            cost = (in_tokens * SUB_AGENT_PRICE_IN) + (out_tokens * SUB_AGENT_PRICE_OUT)
        
        with self._lock:
            self.stats.append({
                "mode": mode,
                "filename": filename,
                "in_tokens": in_tokens,
                "out_tokens": out_tokens,
                "duration": duration,
                "cost": cost,
                "type": call_type,
                "findings_count": findings_count
            })

tracker = GlobalTracker()

# --- Patched LLMClient to capture usage ---
class TrackingLLMClient(LLMClient):
    def __init__(self, *args, **kwargs):
        self.current_mode = "unknown"
        self.current_filename = "unknown"
        self.call_type = "main" # 'main' or 'sub'
        self.findings_count = 0
        super().__init__(*args, **kwargs)

    def chat_completion(self, messages, tools=None):
        start_time = time.time()
        # We need to replicate some logic from LLMClient to get 'usage'
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        for attempt in range(self.max_retries):
            try:
                import requests
                response = requests.post(f"{self.base_url}/chat/completions", headers=headers, json=payload, timeout=90)
                if response.status_code == 429 or response.status_code >= 500:
                    time.sleep(2 ** attempt + random.random())
                    continue
                response.raise_for_status()
                data = response.json()
                
                usage = data.get("usage", {"prompt_tokens": 0, "completion_tokens": 0})
                duration = time.time() - start_time
                
                tracker.add(
                    self.current_mode, 
                    self.current_filename, 
                    usage.get("prompt_tokens", 0), 
                    usage.get("completion_tokens", 0), 
                    duration,
                    self.call_type,
                    self.findings_count
                )

                if "choices" in data and len(data["choices"]) > 0:
                    choice = data["choices"][0]
                    message = choice["message"]
                    return {
                        "role": message["role"],
                        "content": message.get("content"),
                        "tool_calls": message.get("tool_calls")
                    }
                break
            except Exception as e:
                print(f"Tracking Error: {e}")
                if attempt == self.max_retries - 1:
                    return {"role": "assistant", "content": f"Error: {e}"}
                time.sleep(1)
        return {"role": "assistant", "content": "Error"}

# --- Mode Runners ---

def run_baseline(file_path, api_key, model):
    mode = "BA mode"
    filename = os.path.basename(file_path)
    
    # Load findings count
    with open(file_path, 'r') as f:
        data = json.load(f)
    findings_count = len(data.get("findings", []))
    if findings_count == 0: return

    client = TrackingLLMClient(api_key=api_key, model=model)
    client.current_mode = mode
    client.current_filename = filename
    client.call_type = "main"
    client.findings_count = findings_count
    
    # We need to emulate baseline_runner.process_file but use our client
    resolver = baseline_runner.GroundTruthResolver()
    limiter = baseline_runner.FinalRequestLimiter(max_concurrent=1)
    
    # Since process_file creates its own LLMClient, we need to monkey patch it temporarily
    old_client_class = baseline_runner.LLMClient
    baseline_runner.LLMClient = lambda **kwargs: client 
    try:
        baseline_runner.process_file("cost_test", file_path, api_key, resolver, model, limiter)
    finally:
        baseline_runner.LLMClient = old_client_class

def run_agent_mode(file_path, api_key, mode_name, ablation=None):
    # mode_name: 'agent1', 'agent2', 'full'
    mode_label = {
        "agent1": "TA mode (Agent1)",
        "agent2": "TA mode (Agent2)",
        "full": "TA mode (Full)"
    }[mode_name]
    
    filename = os.path.basename(file_path)
    
    # Load findings to get DASP category
    with open(file_path, 'r') as f:
        data = json.load(f)
    findings = data.get("findings", [])
    if not findings: return
    findings_count = len(findings)
    dasp_category = findings[0].get("swc", "Unknown")
    
    # Sol path
    sol_path = baseline_runner.derive_sol_path_from_filename(findings[0]["filename"])
    
    # Patch LLMClient in audit_workflow and sub_agent
    import core.audit_workflow as workflow
    import agents.sub_agent as sa
    
    # Create tracking clients
    sub_client = TrackingLLMClient(api_key=api_key, model=DEFAULT_SUB_AGENT_MODEL)
    sub_client.current_mode = mode_label
    sub_client.current_filename = filename
    sub_client.call_type = "sub"
    sub_client.findings_count = findings_count
    
    main_client = TrackingLLMClient(api_key=api_key, model=DEFAULT_FINAL_VERDICT_MODEL)
    main_client.current_mode = mode_label
    main_client.current_filename = filename
    main_client.call_type = "main"
    main_client.findings_count = findings_count

    # Define absolute template path
    template_path = os.getenv("TEMPLATE_PATH", str(project_root / "prompts" / "decision.txt"))

    # Monkey patch
    original_llm_client = workflow.LLMClient
    
    def mocked_llm_factory(*args, **kwargs):
        model = kwargs.get("model", "")
        if "mini" in model or model == DEFAULT_SUB_AGENT_MODEL:
            return sub_client
        return main_client

    workflow.LLMClient = mocked_llm_factory
    
    try:
        log_dir = os.path.join(OUTPUT_DIR, "logs", mode_name, filename)
        os.makedirs(log_dir, exist_ok=True)
        analyze_case(
            case_id_base=f"cost_{mode_name}",
            json_path=file_path,
            sol_path=sol_path,
            dasp_category=dasp_category,
            log_dir=log_dir,
            api_key=api_key,
            template_path=template_path,
            ablation_mode=ablation
        )
    finally:
        workflow.LLMClient = original_llm_client

def process_single_file_all_modes(file_path, api_key, model):
    filename = os.path.basename(file_path)
    print(f"   -> Processing {filename}...")
    
    # Mode 1: Baseline
    try: run_baseline(file_path, api_key, model)
    except Exception as e: print(f"      Baseline Error for {filename}: {e}")
    
    # Mode 2: Agent1
    try: run_agent_mode(file_path, api_key, "agent1", ablation="agent1")
    except Exception as e: print(f"      Agent1 Error for {filename}: {e}")
    
    # Mode 3: Agent2
    try: run_agent_mode(file_path, api_key, "agent2", ablation="agent2")
    except Exception as e: print(f"      Agent2 Error for {filename}: {e}")
    
    # Mode 4: Full Agent
    try: run_agent_mode(file_path, api_key, "full", ablation=None)
    except Exception as e: print(f"      Full Agent Error for {filename}: {e}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", default="slither", help="Comma-separated list of tools (e.g. slither,mythril)")
    parser.add_argument("--samples", type=int, default=5, help="Number of samples to draw PER TOOL")
    parser.add_argument("--workers", type=int, default=4, help="Number of parallel files to process")
    parser.add_argument("--model", default="google/gemini-3-flash-preview")
    args = parser.parse_args()

    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        print("Error: OPENROUTER_API_KEY not set")
        return

    tools = [t.strip() for t in args.tool.split(",")]
    all_sampled_files = []

    # 1. Collect and sample files PER TOOL
    for tool in tools:
        tool_dir = os.path.join(CLEAN_BASE_DIR, tool)
        if not os.path.exists(tool_dir):
            print(f"Warning: Tool directory {tool_dir} not found. Skipping.")
            continue
            
        tool_files = []
        for root, _, files in os.walk(tool_dir):
            for f in files:
                if f.endswith(".json"):
                    tool_files.append(os.path.join(root, f))
        
        if len(tool_files) > args.samples:
            sampled = random.sample(tool_files, args.samples)
        else:
            sampled = tool_files
        
        print(f"Collected {len(sampled)} samples for tool: {tool}")
        all_sampled_files.extend(sampled)

    if not all_sampled_files:
        print("No files found to process.")
        return

    print(f"Starting Cost Analysis on {len(all_sampled_files)} total sampled files with {args.workers} workers...")

    # 2. Run modes in parallel
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(process_single_file_all_modes, f, api_key, args.model): f for f in all_sampled_files}
        completed = 0
        for future in as_completed(futures):
            completed += 1
            print(f"Progress: {completed}/{len(all_sampled_files)} files processed.")

    # 3. Analyze and Report
    df = pd.DataFrame(tracker.stats)
    if df.empty:
        print("No statistics collected.")
        return

    # Group by mode and filename to get per-contract costs
    per_contract = df.groupby(['mode', 'filename']).agg({
        'cost': 'sum',
        'in_tokens': 'sum',
        'out_tokens': 'sum',
        'duration': 'sum',
        'findings_count': 'max' # Each call in the same mode/file has same count
    }).reset_index()

    # Aggregate by mode
    summary = per_contract.groupby('mode').agg({
        'cost': ['mean', 'median', 'min', 'max', 'sum'],
        'in_tokens': 'mean',
        'out_tokens': 'mean',
        'duration': ['mean', 'sum'],
        'findings_count': 'sum'
    })

    # Flatten columns
    summary.columns = [
        'Avg. Cost', 'Median Cost', 'Min Cost', 'Max Cost', 'Total Cost',
        'Avg. In Tokens', 'Avg. Out Tokens', 'Avg. Execution Time', 'Total Time', 'Total Findings'
    ]
    
    # Calculate per finding stats
    summary['Avg. Cost per Finding'] = summary['Total Cost'] / summary['Total Findings']
    summary['Avg. Time per Finding'] = summary['Total Time'] / summary['Total Findings']

    # Format
    summary['Cost Range'] = summary.apply(lambda r: f"[${r['Min Cost']:.2f}, ${r['Max Cost']:.2f}]", axis=1)
    summary['Avg. Cost'] = summary['Avg. Cost'].apply(lambda x: f"${x:.2f}")
    summary['Median Cost'] = summary['Median Cost'].apply(lambda x: f"${x:.2f}")
    summary['Avg. Cost per Finding'] = summary['Avg. Cost per Finding'].apply(lambda x: f"${x:.4f}")
    summary['Avg. Time per Finding'] = summary['Avg. Time per Finding'].apply(lambda x: f"{x:.2f}s")
    summary['Avg. Token per Contract'] = (summary['Avg. In Tokens'] + summary['Avg. Out Tokens']).apply(lambda x: f"{x:,.2f}")
    summary['Avg. Execution Time'] = summary['Avg. Execution Time'].apply(lambda x: f"{x:.2f}s")

    report_cols = ['Avg. Cost', 'Median Cost', 'Cost Range', 'Avg. Token per Contract', 'Avg. Execution Time', 'Avg. Cost per Finding', 'Avg. Time per Finding']
    final_report = summary[report_cols]

    print("\n" + "="*120)
    print("TABLE: Cost Analysis of LLM-Audit Framework")
    print("="*120)
    print(final_report.to_string())
    print("="*120)

    # Save to CSV
    final_report.to_csv(os.path.join(OUTPUT_DIR, "cost_analysis_report.csv"))
    per_contract.to_csv(os.path.join(OUTPUT_DIR, "per_contract_details.csv"))
    print(f"Reports saved to {OUTPUT_DIR}")

if __name__ == "__main__":
    main()
