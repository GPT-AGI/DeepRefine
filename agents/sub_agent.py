import json
import os
from agents.definitions import get_tool_schema
from core.executor import ToolExecutor

class SubAgent:
    def __init__(self, tool_name, llm_client, executor: ToolExecutor):
        self.tool_name = tool_name
        self.llm_client = llm_client
        self.executor = executor
        self.schema = get_tool_schema(tool_name)
        self.MAX_RETRIES = 3

    # [NEW PARAMETER] solc_path
    def run_batch_investigation(self, file_path, full_source_code, findings_list, log_dir=None, solc_path=None, subagent_limiter=None):
        """
        Batch Analysis with Robust Fallback Strategies.
        """
        findings_summary = []
        for i, f in enumerate(findings_list):
            findings_summary.append({
                "index": i,
                "vuln_name": f.get("name"),
                "function": f.get("function"),
                "line": f.get("line"),
                "message": f.get("message", "")[:200] 
            })

        findings_json = json.dumps(findings_summary, indent=2)

        # Extract SWC types for special guidance
        swc_types = []
        for finding in findings_list:
            swc = finding.get("swc", "")
            if swc and swc not in swc_types:
                swc_types.append(swc)

        # Build SWC-specific guidance
        swc_guidance = ""
        if any("SWC-104" in swc for swc in swc_types):
            swc_guidance += "\n- For SWC-104 findings, PRIORITIZE analyzing lines with unchecked-transfer-return or unchecked-lowlevel-call patterns."
        if any("SWC-107" in swc for swc in swc_types):
            swc_guidance += "\n- For SWC-107 findings, FOCUS on the external call line MOST LIKELY to trigger reentrancy attacks (typically state-changing external calls before internal state updates)."

        messages = [
            {
                "role": "system",
                "content": f"""You are a security analyst expert in using {self.tool_name}.

Task:
1. Review the provided Source Code and the Findings List.
2. For EACH finding, decide if {self.tool_name} is needed to verify it.
3. If yes, call `run_{self.tool_name}`.

CRITICAL:
- You MUST include `finding_index` in the arguments to map the call back to the finding.
- `target_snippet` MUST be a SINGLE LINE of code (no newline characters).
  If the relevant logic spans multiple lines, choose the MOST REPRESENTATIVE line
  (e.g. the external call, the require/assert, or the state write) instead of pasting
  the whole multi-line block or function body.
- `target_snippet` MUST be a line from **inside** the function BODY, NOT the function
  signature line (do NOT pass lines that start with `function`, `constructor`, or only
  contain the declaration).
- Do NOT pass an entire function or multi-line block into `target_snippet`.{swc_guidance}
"""
            },
            {
                "role": "user",
                "content": (
                    f"Source Code:\n{full_source_code[:60000]}...\n\n"
                    f"Findings List:\n{findings_json}\n\n"
                    "Analyze and call tools where necessary. "
                    "When you call a tool, always provide a ONE-LINE `target_snippet` "
                    "from inside the function body (not the function signature)."
                ),
            },
        ]

        # Apply sub-agent concurrency limiter if provided
        if subagent_limiter:
            subagent_limiter.acquire()

        try:
            response = self.llm_client.chat_completion(messages, tools=[self.schema])
        except Exception as e:
            print(f"   ! [Agent-{self.tool_name}] LLM Error: {e}")
            if subagent_limiter:
                subagent_limiter.release()
            return {}
        finally:
            if subagent_limiter:
                try:
                    subagent_limiter.release()
                except Exception:
                    pass
        
        batch_results = {} 
        
        if log_dir:
            trace_file = os.path.join(log_dir, f"trace_{self.tool_name}.json")
            with open(trace_file, "w") as f:
                json.dump(response.get("tool_calls", []), f, indent=2)

        if response.get("tool_calls"):
            tool_calls = response["tool_calls"]
            is_count_matching = (len(tool_calls) == len(findings_list))

            for call_seq_index, call in enumerate(tool_calls):
                try:
                    args = json.loads(call["function"]["arguments"])
                    idx = args.get("finding_index")
                    target = args.get("target_snippet", "")

                    if idx is None:
                        if len(findings_list) == 1:
                            idx = 0
                        elif is_count_matching:
                            idx = call_seq_index
                        else:
                            if call_seq_index < len(findings_list):
                                idx = call_seq_index
                            else:
                                continue
                    
                    try:
                        idx = int(idx)
                    except ValueError:
                        continue

                    if idx < 0 or idx >= len(findings_list):
                        continue

                    finding_ctx = findings_list[idx]
                    contract = finding_ctx.get("contract", "Unknown")
                    function = finding_ctx.get("function", "Unknown")

                    # Retry logic for tool execution
                    tool_output = None
                    last_error = None
                    for retry_count in range(self.MAX_RETRIES):
                        try:
                            # [NEW] Pass solc_path to executor
                            tool_output = self.executor.execute_tool(
                                self.tool_name,
                                file_path,
                                contract,
                                function,
                                target,
                                solc_path=solc_path
                            )
                            # Success: break out of retry loop
                            break
                        except Exception as retry_error:
                            last_error = retry_error
                            if retry_count < self.MAX_RETRIES - 1:
                                # Will retry silently
                                continue

                    # Only set result if tool execution succeeded
                    if tool_output is not None:
                        batch_results[idx] = tool_output
                    else:
                        # All retries failed, log error (will be caught by outer except)
                        raise Exception(f"Tool execution failed after {self.MAX_RETRIES} attempts: {last_error}")

                except json.JSONDecodeError:
                    continue
                except Exception as e:
                    print(f"     [Error] Tool execution failed for idx {idx}: {e}")
                    continue
        
        return batch_results