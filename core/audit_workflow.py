import os
import json
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import time
import random
import re
from pathlib import Path
from core.executor import ToolExecutor
from agents.llm_client import LLMClient
from agents.sub_agent import SubAgent
from core.solc_manager import SolcVersionManager # [NEW Import]

# --- Paths ---
CORE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CORE_DIR.parent
DEFAULT_PROMPTS_DIR = REPO_ROOT / "prompts"
DEFAULT_TEMPLATE_PATH = DEFAULT_PROMPTS_DIR / "decision.txt"

# --- Configuration Defaults ---
DEFAULT_SUB_AGENT_MODEL = "openai/gpt-5"
DEFAULT_FINAL_VERDICT_MODEL = "openai/gpt-5"

# --- Final Auditor Request Limiter (controls concurrency and spacing) ---
class FinalRequestLimiter:
    def __init__(self, max_concurrent: int = 1, min_interval: float = 1.0):
        self.semaphore = threading.Semaphore(max(1, max_concurrent))
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def acquire(self):
        self.semaphore.acquire()
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.time()
            wait = self.min_interval - (now - self._last_ts)
            if wait > 0:
                time.sleep(wait)
            self._last_ts = time.time()

    def release(self):
        self.semaphore.release()

_FINAL_LIMITER_CACHE = {}

def get_final_limiter(max_concurrent: int, min_interval: float) -> FinalRequestLimiter:
    key = (max_concurrent, min_interval)
    if key not in _FINAL_LIMITER_CACHE:
        _FINAL_LIMITER_CACHE[key] = FinalRequestLimiter(max_concurrent, min_interval)
    return _FINAL_LIMITER_CACHE[key]

# --- Sub-Agent Request Limiter (controls concurrency of sub-agent LLM calls) ---
class SubAgentRequestLimiter:
    def __init__(self, max_concurrent: int = 8):
        self.semaphore = threading.Semaphore(max(1, max_concurrent))

    def acquire(self):
        self.semaphore.acquire()

    def release(self):
        self.semaphore.release()

_SUBAGENT_LIMITER_CACHE = {}

def get_subagent_limiter(max_concurrent: int) -> SubAgentRequestLimiter:
    key = max_concurrent
    if key not in _SUBAGENT_LIMITER_CACHE:
        _SUBAGENT_LIMITER_CACHE[key] = SubAgentRequestLimiter(max_concurrent)
    return _SUBAGENT_LIMITER_CACHE[key]


def _strip_large_block_comments(code: str, max_lines: int = 10) -> str:
    """
    Remove /* ... */ block comments that span more than max_lines lines.
    Keeps surrounding code intact; only the large comment body is removed.
    """
    def _maybe_strip(match: re.Match) -> str:
        text = match.group(0)
        line_count = text.count("\n") + 1
        return "" if line_count > max_lines else text

    return re.sub(r"/\*.*?\*/", _maybe_strip, code, flags=re.DOTALL)

def load_and_format_prompt(template_path, vuln_name, source_code, combined_report, ablation_mode=None, sub_agent_section=None):
    """Reads the FP COT template and replaces placeholders (including sub-agent section)."""
    # Use absolute path if template_path is not an absolute path
    if not os.path.isabs(template_path):
        # First try relative to the current working directory
        if os.path.exists(template_path):
            template_path = os.path.abspath(template_path)
        # Then try relative to the repo root
        elif (REPO_ROOT / template_path).exists():
            template_path = str(REPO_ROOT / template_path)
        # Fall back to default template in prompts/ directory
        elif (DEFAULT_PROMPTS_DIR / os.path.basename(template_path)).exists():
            template_path = str(DEFAULT_PROMPTS_DIR / os.path.basename(template_path))
        else:
            raise FileNotFoundError(f"Template file not found: {template_path}")
    
    # Base directory for other prompts should be the same as template_path's directory
    prompts_dir = os.path.dirname(template_path)

    with open(template_path, 'r', encoding='utf-8') as f:
        template_content = f.read()

    json_report_str = json.dumps(combined_report, indent=2, ensure_ascii=False)

    # Select specific example snippet for the prompt based on vulnerability name/SWC
    findings = combined_report.get("findings", [])
    vuln_indicators = [str(finding.get("swc", "")).lower() + str(finding.get("name", "")).lower() for finding in findings]
    
    if any(x in ind for ind in vuln_indicators for x in ["swc-104", "unchecked_transfer"]):
        vuln_type = "unchecked_transfer"
    elif any(x in ind for ind in vuln_indicators for x in ["swc-113", "access_control"]):
        vuln_type = "access_control"
    elif any(x in ind for ind in vuln_indicators for x in ["swc-107", "reentrancy"]):
        vuln_type = "reentrancy"
    else:
        vuln_type = "default"

    example_name = f"{vuln_type}_example.txt"

    # Load the appropriate example file
    example_path = os.path.join(prompts_dir, example_name)
    if not os.path.exists(example_path):
        # Try finding it in the default prompts dir if it's missing from where template is
        example_path = str(DEFAULT_PROMPTS_DIR / example_name)
        if not os.path.exists(example_path):
            raise FileNotFoundError(f"Example file not found: {example_name} (checked {prompts_dir} and {DEFAULT_PROMPTS_DIR})")

    with open(example_path, 'r', encoding='utf-8') as f:
        vuln_example_content = f.read()

    # Add specific guidance if applicable
    specific_guidance = ""
    guidance_name = f"{vuln_type}_guidance.txt"
    if vuln_type != "default":
        try:
            guidance_file = os.path.join(prompts_dir, guidance_name)
            if not os.path.exists(guidance_file):
                guidance_file = str(DEFAULT_PROMPTS_DIR / guidance_name)
            if os.path.exists(guidance_file):
                with open(guidance_file, 'r', encoding='utf-8') as f:
                    specific_guidance = "\n" + f.read().strip()
        except Exception:
            # If file reading fails, use empty guidance
            pass

    # Build sub-agent section
    if sub_agent_section is None:
        sub_template_path = os.path.join(prompts_dir, "sub_agent_aggregate.txt")
        if not os.path.exists(sub_template_path):
            sub_template_path = str(DEFAULT_PROMPTS_DIR / "sub_agent_aggregate.txt")
        
        if os.path.exists(sub_template_path):
            with open(sub_template_path, 'r', encoding='utf-8') as f:
                sub_template_content = f.read()
            
            sub_agent_section = sub_template_content
            sub_agent_section = sub_agent_section.replace("{daspx_xxx placehold}", vuln_name)
            sub_agent_section = sub_agent_section.replace("{json report placehold}", json_report_str)
            sub_agent_section = sub_agent_section.replace("{swc_example_placeholder}", vuln_example_content)
            # Use a more generic placeholder name if possible, or keep these for backward compatibility
            sub_agent_section = sub_agent_section.replace("{swc_104_guidance_placeholder}", specific_guidance if vuln_type == "unchecked_transfer" else "")
            sub_agent_section = sub_agent_section.replace("{swc_113_guidance_placeholder}", specific_guidance if vuln_type == "access_control" else "")
            sub_agent_section = sub_agent_section.replace("{swc_107_guidance_placeholder}", specific_guidance if vuln_type == "reentrancy" else "")
        else:
             # Fallback if the file itself is missing
             sub_agent_section = ""

    prompt = template_content.replace("{daspx_xxx placehold}", vuln_name)
    prompt = prompt.replace("{solidity source code placehold}", source_code)
    prompt = prompt.replace("{json report placehold}", json_report_str)
    prompt = prompt.replace("{swc_example_placeholder}", vuln_example_content)
    # Mapping specific_guidance back to the placeholders in the decision.txt / sub_agent_aggregate.txt
    prompt = prompt.replace("{swc_104_guidance_placeholder}", specific_guidance if vuln_type == "unchecked_transfer" else "")
    prompt = prompt.replace("{swc_113_guidance_placeholder}", specific_guidance if vuln_type == "access_control" else "")
    prompt = prompt.replace("{swc_107_guidance_placeholder}", specific_guidance if vuln_type == "reentrancy" else "")
    prompt = prompt.replace("{sub_agent_placeholder}", sub_agent_section)
    return prompt

def run_agent_task(agent_name, agent_instance, sol_path, full_source_code, findings, log_dir, solc_path, subagent_limiter):
    """Helper wrapper for concurrent execution."""
    try:
        # Pass solc_path to the agent
        result = agent_instance.run_batch_investigation(
            sol_path, full_source_code, findings, log_dir, solc_path, subagent_limiter
        )
        return agent_name, result
    except Exception as e:
        print(f"   ! Error running {agent_name}: {e}")
        return agent_name, {}

def analyze_case(
    case_id_base: str,
    json_path: str,
    sol_path: str,
    dasp_category: str,
    log_dir: str,
    api_key: str,
    active_tools: list = None,
    template_path: str = None,
    subagent_max_concurrent: int = 8,
    final_max_concurrent: int = 1,
    final_min_interval: float = 1.0,
    ablation_mode: str = None
):
    """
    Core workflow: File-Centric Batch Analysis.
    Supports Dynamic Solc Versioning.
    """
    if template_path is None:
        template_path = str(DEFAULT_TEMPLATE_PATH)

    if ablation_mode == "agent1":
        active_tools = ["tool1"]
    elif ablation_mode == "agent2":
        active_tools = ["tool2"]
    elif active_tools is None:
        active_tools = ["tool1", "tool2", "tool3", "tool4"]

    results_list = []

    # 1. Load SAST Report (supports both original and preprocessed formats)
    try:
        with open(json_path, 'r') as f:
            raw_data = json.load(f)
        # New cleaned format: {"findings": [...]}
        if isinstance(raw_data, dict) and "findings" in raw_data:
            findings = raw_data.get("findings", [])
        # Legacy format: list of findings
        elif isinstance(raw_data, list):
            findings = raw_data
        # Single-finding dict
        else:
            findings = [raw_data]
    except Exception as e:
        return [{"id": f"{case_id_base}_err", "verdict": "ERROR", "error": f"JSON Load Error: {e}"}]

    # 2. Load Full Source Code
    try:
        with open(sol_path, 'r', encoding='utf-8') as f:
            full_source_code = f.read()
    except Exception as e:
        return [{"id": f"{case_id_base}_err", "verdict": "ERROR", "error": f"Solidity Load Error: {e}"}]

    with open(os.path.join(log_dir, "source.sol"), "w", encoding="utf-8") as f:
        f.write(full_source_code)

    # [NEW STEP] Determine Solc Version
    solc_version = SolcVersionManager.extract_version(full_source_code)
    solc_path = SolcVersionManager.get_solc_path(solc_version)
    # Optional: Log version info for debug
    # print(f"   [Info] Detected Solc Version: {solc_version} -> {solc_path}")

    # 3. Initialize Agents
    sub_agent_client = LLMClient(api_key=api_key, model=DEFAULT_SUB_AGENT_MODEL, mock_mode=False, temperature=0)
    auditor_client = LLMClient(api_key=api_key, model=DEFAULT_FINAL_VERDICT_MODEL, mock_mode=False, temperature=0)
    executor = ToolExecutor(base_dir=str(REPO_ROOT))

    agents = {}
    possible_tools = ["tool1", "tool2", "tool3", "tool4"]
    for tool_name in possible_tools:
        if tool_name in active_tools:
            agents[tool_name] = SubAgent(tool_name, sub_agent_client, executor)

    # 4. Batch Investigation (PARALLELIZED)
    aggregated_tool_results = {} 
    
    subagent_limiter = get_subagent_limiter(subagent_max_concurrent)

    if agents:
        with ThreadPoolExecutor(max_workers=len(agents)) as tpe:
            future_to_agent = {
                # Pass solc_path and subagent limiter to the helper
                tpe.submit(run_agent_task, name, agent, sol_path, full_source_code, findings, log_dir, solc_path, subagent_limiter): name
                for name, agent in agents.items()
            }
            
            for future in as_completed(future_to_agent):
                name, result = future.result()
                aggregated_tool_results[name] = result
    
    # 5. Aggregate for Auditor
    # Merge original findings with sub-agent investigation results (per finding).
    findings_with_tools = []
    for idx, finding in enumerate(findings):
        specific_tool_outputs = {}

        for tool_name in active_tools:
            batch_res = aggregated_tool_results.get(tool_name, {})
            if idx in batch_res:
                specific_tool_outputs[tool_name] = batch_res[idx]
            else:
                specific_tool_outputs[tool_name] = "Skipped (Not deemed relevant by Sub-Agent)"

        merged = dict(finding)
        # Remove fields not needed in final prompt
        merged.pop("name", None)
        merged.pop("filename", None)
        merged["sub_agent_investigation"] = specific_tool_outputs
        findings_with_tools.append(merged)

    # 6. Generate Final Prompt
    # New schema for auditor: pass in the enriched findings list.
    combined_report_for_prompt = {
        "findings": findings_with_tools
    }

    # For ablation (single agent), inject findings JSON directly into sub_agent_placeholder
    sub_agent_section_override = None
    if ablation_mode in ("agent1", "agent2"):
        sub_agent_section_override = json.dumps(combined_report_for_prompt, indent=2, ensure_ascii=False)

    # Strip oversized block comments (e.g., long licenses) before constructing the prompt
    cleaned_source_code = _strip_large_block_comments(full_source_code)

    final_prompt = load_and_format_prompt(
        template_path, 
        dasp_category, 
        cleaned_source_code, 
        combined_report_for_prompt,
        ablation_mode=ablation_mode,
        sub_agent_section=sub_agent_section_override
    )

    with open(os.path.join(log_dir, "final_prompt_aggregated.txt"), "w", encoding="utf-8") as f:
        f.write(final_prompt)
        f.flush()

    # 7. Call Auditor (rate-limited with shared limiter)
    final_limiter = get_final_limiter(final_max_concurrent, final_min_interval)

    system_prompt = """
You are a Lead Smart Contract Auditor.

You receive:
- The FULL Solidity source code of a contract.
- A JSON object containing a field `findings`, which is an array.
  Each element in `findings` represents ONE SAST finding for the SAME target vulnerability class
  (e.g. a specific SWC category). Each finding includes (at least): contract, function, swc,
  message (tool note), and any sub_agent_investigation details.

Your Task:
1. For EACH finding in `findings`, decide whether it is a TRUE POSITIVE (TP) or FALSE POSITIVE (FP)
   with respect to the GIVEN vulnerability class.
2. Use BOTH the local `source_code` snippet of that finding AND the FULL contract code to make your decision.
3. Consider the following criteria for TP/FP classification:
   - **TP if ANY of:** exploitable by attacker, unexpected behavior, cross-function exploitation,etc.
   - **FP if ANY of:** completely safe (code + business logic), no downstream impact
   - When in doubt, mark as TP rather than FP.
4. **Critical Security Assumption:** NEVER assume any address (including contract owner, admin, etc.) is trustworthy. Owners can be malicious, compromised, or controlled by attackers. Always analyze from an adversarial perspective.

Output Format (CRITICAL):
- Return a JSON ARRAY.
- The array MUST have the SAME length and order as the input `findings` array.
- Each element MUST be an object with EXACTLY these fields:
  {
    "contract": "<contract name>",
    "function": "<function name or signature>",
    "result": "TP" or "FP",
    "reason": "<short explanation (1-3 sentences) justifying the verdict>"
  }

Rules:
- `result` MUST be exactly "TP" or "FP".
- `contract` and `function` SHOULD match the input finding.
- `reason` should briefly explain your decision (1-3 sentences).
"""

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": final_prompt}
    ]

    try:
        # Final auditor request with limiter and retries on 429/5xx
        max_attempts = 3
        attempt = 0
        verdict_response = None
        last_error = None
        backoff = 1.0
        start_ts = time.time()
        print(f"[FINAL] Start {case_id_base} (findings={len(findings)}, limiter conc={final_max_concurrent}, interval={final_min_interval}s)")
        while attempt < max_attempts:
            attempt += 1
            try:
                final_limiter.acquire()
                verdict_response = auditor_client.chat_completion(messages)
                last_error = None
                break
            except Exception as e:
                err_str = str(e) if e else ""
                last_error = err_str
                # Retry only on 429 or 5xx-like errors
                should_retry = ("429" in err_str) or ("Too Many Requests" in err_str) or (" 5" in err_str) or ("HTTP 5" in err_str) or ("Server Error" in err_str)
                if attempt >= max_attempts or not should_retry:
                    raise
                # Exponential backoff with jitter (1.5x ~ 2.0x)
                factor = random.uniform(1.5, 2.0)
                backoff *= factor
                print(f"[FINAL] Retry {case_id_base} attempt {attempt}/{max_attempts} after error: {err_str[:120]} | sleeping {backoff:.2f}s")
                time.sleep(backoff)
            finally:
                final_limiter.release()
        if verdict_response is None:
            raise Exception(f"Auditor request failed: {last_error}")
        content = verdict_response.get('content', '')
        
        if content.startswith("```json"):
            content = content.strip("```json").strip("```")
        elif content.startswith("```"):
            content = content.strip("```")
        
        with open(os.path.join(log_dir, "final_verdict_raw.json"), "w") as f:
            f.write(content)

        final_json = json.loads(content)

        # New expected format: a JSON array, one element per finding, in order.
        if isinstance(final_json, list):
            verdict_list = final_json
            file_verdict = "UNKNOWN"
        else:
            # Fallback: treat as no structured results
            verdict_list = []
            file_verdict = "UNKNOWN"

        # A. Process Original Findings (one record per input finding)
        for idx, finding in enumerate(findings):
            finding_unique_id = f"{case_id_base}_{idx}"
            
            record = {
                "id": finding_unique_id,
                "dasp": dasp_category,
                "tool": "unknown", 
                "ground_truth": "unknown",
                "status": "failed",
                "verdict": "ERROR",
                "file_verdict": file_verdict, 
                "reasoning": "Auditor did not return a structured verdict for this index",
                "error": None
            }

            if idx < len(verdict_list):
                v_data = verdict_list[idx]
                record["contract"] = v_data.get("contract", record.get("contract"))
                record["verdict"] = v_data.get("result", "UNKNOWN")
                record["reasoning"] = v_data.get("reason", "")
                record["status"] = "success"
            
            results_list.append(record)

        dur = time.time() - start_ts
        print(f"[FINAL] Done {case_id_base} in {dur:.1f}s")

    except Exception as e:
        error_msg = f"Batch Auditor Error: {str(e)}"
        for idx in range(len(findings)):
            results_list.append({
                "id": f"{case_id_base}_{idx}",
                "dasp": dasp_category,
                "verdict": "ERROR",
                "file_verdict": "ERROR",
                "reasoning": traceback.format_exc(),
                "error": error_msg
            })
        
        with open(os.path.join(log_dir, "error_auditor.log"), "w") as f:
            f.write(traceback.format_exc())

    return results_list