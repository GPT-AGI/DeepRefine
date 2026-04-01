import sys
import json
import argparse
import traceback
import difflib
import re
from typing import Dict, Any, List, Optional, Set

# --- Slither Import ---
try:
    from slither import Slither
    from slither.core.cfg.node import NodeType
    from slither.slithir.operations import (
        OperationWithLValue,
        InternalCall,
        HighLevelCall,
        LowLevelCall,
        EventCall,
        SolidityCall,
        Send,
        Transfer,
        Index,
        Binary
    )
    from slither.core.variables.state_variable import StateVariable
except ImportError:
    pass

class TaintPropagationScope:
    """
    Tool 3: Taint Propagation Scope (污点传播范围分析器) v3.5
    对应维度: Impact Radius (影响半径)
    分析目标: 追踪漏洞点涉及的数据最终流向了哪里，修改了什么状态。
    
    升级记录 v3.5:
    1. [Refactor] 结构重组: 将输出分离为 `taint_impact_analysis` (污点因果) 和 `execution_context_lookahead` (执行时序) 两个平级字段，消除语义歧义。
    2. [Upgrade] Execution Context 升级: 支持跨函数 (Cross-function) 窥探。
    3. [New] Event Context: 在后续上下文中增加 Event 检测。
    """

    def __init__(self):
        pass

    def _format_node(self, node) -> str:
        """Helper to format node source for display."""
        if hasattr(node, 'expression') and node.expression:
            return str(node.expression)
        return str(node)

    def _tokenize(self, code: str) -> Set[str]:
        """Splits code into tokens, removing whitespace and special chars."""
        return set(re.split(r'[^a-zA-Z0-9_]+', code)) - {''}

    def _is_state_variable(self, var):
        """Check if a variable is a State Variable."""
        return isinstance(var, StateVariable)

    def _get_tainted_vars_str(self, vars_iterable, taint_set) -> str:
        """Helper to extract names of tainted variables involved in an operation."""
        tainted_names = []
        for v in vars_iterable:
            if v in taint_set:
                if hasattr(v, 'name'):
                    tainted_names.append(v.name)
                else:
                    tainted_names.append(str(v))
        return ", ".join(tainted_names)

    def find_target_node(self, function, target_code: str):
        """
        Robustly matches target code to a node using hybrid Token+String matching.
        """
        best_node = None
        best_score = 0.0
        
        target_tokens = self._tokenize(target_code)
        target_clean = target_code.replace(" ", "").replace(";", "")
        
        debug_candidates = []

        if not function.nodes:
            return None, 0.0, ["Function has no nodes"]

        for node in function.nodes:
            expr_src = str(node.expression) if node.expression else str(node)
            raw_src = ""
            if hasattr(node.source_mapping, 'content'):
                 s = node.source_mapping
                 if len(s.content) > s.start + s.length:
                     raw_src = s.content[s.start : s.start + s.length]
            
            node_tokens = self._tokenize(expr_src) | self._tokenize(raw_src)
            common_tokens = target_tokens.intersection(node_tokens)
            
            if not target_tokens:
                token_score = 0
            else:
                token_score = len(common_tokens) / len(target_tokens)

            node_clean = expr_src.replace(" ", "")
            raw_clean = raw_src.replace(" ", "").replace("\n", "")
            
            str_score = 0.0
            if target_clean in node_clean or (raw_clean and target_clean in raw_clean):
                str_score = 1.0
            else:
                ratio_a = difflib.SequenceMatcher(None, target_clean, node_clean).ratio()
                ratio_b = difflib.SequenceMatcher(None, target_clean, raw_clean).ratio() if raw_clean else 0
                str_score = max(ratio_a, ratio_b)

            final_score = (token_score * 0.6) + (str_score * 0.4)
            if len(common_tokens) >= len(target_tokens) * 0.8: 
                final_score = max(final_score, 0.85)

            debug_candidates.append(f"Line {node.source_mapping.lines if node.source_mapping else '?'}: {expr_src[:30]}... (Score: {final_score:.2f})")

            if final_score > best_score:
                best_score = final_score
                best_node = node

        return best_node, best_score, debug_candidates

    def _get_reachable_nodes(self, start_node) -> Set[int]:
        """BFS to find all reachable node IDs."""
        if not start_node: return set()
        reachable = set()
        queue = [start_node]
        reachable.add(start_node.node_id)
        while queue:
            curr = queue.pop(0)
            for son in curr.sons:
                if son.node_id not in reachable:
                    reachable.add(son.node_id)
                    queue.append(son)
        return reachable

    def _analyze_implicit_impacts(self, function, tainted_if_nodes: Set[Any], impacts_dict: Dict):
        """Analyzes Implicit Flows (Control Dependencies)."""
        implicit_nodes_map = {} 

        for if_node in tainted_if_nodes:
            nodes_true = self._get_reachable_nodes(if_node.son_true)
            nodes_false = self._get_reachable_nodes(if_node.son_false)
            intersection = nodes_true.intersection(nodes_false) if nodes_false else set()
            exclusive_nodes = (nodes_true.union(nodes_false)) - intersection
            
            for nid in exclusive_nodes:
                if nid not in implicit_nodes_map: implicit_nodes_map[nid] = []
                implicit_nodes_map[nid].append(if_node)

        for node in function.nodes:
            if node.node_id in implicit_nodes_map:
                responsible_ifs = implicit_nodes_map[node.node_id]
                if_sources = [self._format_node(rif) for rif in responsible_ifs]
                reason = f"Protected by tainted IF condition(s): {'; '.join(if_sources)}"

                for var in node.variables_written:
                    if self._is_state_variable(var):
                        impacts_dict["implicit_state_writes"].append({
                            "variable": var.name,
                            "type": str(var.type),
                            "location": f"Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                            "source_code": self._format_node(node),
                            "control_dependency": reason
                        })

                for ir in node.irs:
                    if isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)):
                        call_type = "HighLevel" if isinstance(ir, HighLevelCall) else "LowLevel"
                        impacts_dict["implicit_calls"].append({
                            "type": "implicit_external_call",
                            "details": f"{call_type} call executed only if tainted condition met",
                            "code": self._format_node(node),
                            "control_dependency": reason
                        })
                    elif isinstance(ir, EventCall):
                         impacts_dict["implicit_events"].append({
                            "name": ir.name,
                            "code": self._format_node(node),
                            "control_dependency": reason
                        })

    def analyze_internal_function(self, func, tainted_args_indices: List[int], visited_funcs: Set[str] = None) -> Dict[str, List]:
        """
        Recursively scan an internal function for impacts.
        """
        if visited_funcs is None: visited_funcs = set()
        
        impacts = {
            "state_writes": [],
            "events": [],
            "calls_and_logic": []
        }

        if func.name in visited_funcs:
            return impacts
        visited_funcs.add(func.name)

        # Map indices to actual parameters
        local_taint = set()
        if func.parameters:
            for idx in tainted_args_indices:
                if idx < len(func.parameters):
                    local_taint.add(func.parameters[idx])

        for node in func.nodes:
            # 1. Taint check
            vars_read_set = set(node.variables_read)
            is_tainted = bool(vars_read_set.intersection(local_taint))
            
            # If node is tainted, record impact
            if is_tainted:
                self._record_node_impact(node, local_taint, impacts, context_prefix=f"[Inside {func.name}] ")
                
                # Propagate local taint
                if node.variables_written:
                    for v in node.variables_written:
                        local_taint.add(v)

            # 2. Handle Recursive Internal Calls
            for ir in node.irs:
                if isinstance(ir, InternalCall) and ir.function:
                    inner_tainted_indices = []
                    is_call_tainted = False
                    for idx, arg in enumerate(ir.arguments):
                        if arg in local_taint:
                            inner_tainted_indices.append(idx)
                            is_call_tainted = True
                    
                    if is_call_tainted:
                        inner_impacts = self.analyze_internal_function(ir.function, inner_tainted_indices, visited_funcs)
                        impacts["state_writes"].extend(inner_impacts["state_writes"])
                        impacts["events"].extend(inner_impacts["events"])
                        impacts["calls_and_logic"].extend(inner_impacts["calls_and_logic"])
        
        visited_funcs.remove(func.name) 
        return impacts

    def _record_node_impact(self, node, current_taint_set, results_dict, context_prefix=""):
        """Classifies a node's operation into explicit impacts."""
        node_src = self._format_node(node)
        
        # 1. State Writes (SSTORE)
        for var in node.variables_written:
            if self._is_state_variable(var):
                tainted_deps = self._get_tainted_vars_str(node.variables_read, current_taint_set)
                reason = f"Depends on tainted: {tainted_deps}" if tainted_deps else "Direct write in tainted flow"
                
                results_dict["state_writes"].append({
                    "variable": var.name,
                    "type": str(var.type),
                    "location": f"{context_prefix}Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                    "source_code": node_src,
                    "taint_details": reason
                })

        # 2. IR Operations
        for ir in node.irs:
            # Events
            if isinstance(ir, EventCall):
                if set(ir.read).intersection(current_taint_set):
                    tainted_vars = self._get_tainted_vars_str(ir.read, current_taint_set)
                    results_dict["events"].append({
                        "name": ir.name,
                        "location": f"{context_prefix}Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                        "params": [str(x) for x in ir.read],
                        "tainted_params": tainted_vars
                    })

            # External Calls
            elif isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)):
                if set(ir.read).intersection(current_taint_set):
                    tainted_vars = self._get_tainted_vars_str(ir.read, current_taint_set)
                    call_type = "HighLevel" if isinstance(ir, HighLevelCall) else "LowLevel"
                    
                    # [NEW] Delegatecall Detection
                    is_delegate = "delegatecall" in str(node.expression).lower()
                    
                    results_dict["calls_and_logic"].append({
                        "type": "delegatecall" if is_delegate else "external_call",
                        "details": f"{call_type} call using tainted data: {tainted_vars}",
                        "code": node_src
                    })
            
            # [NEW] Selfdestruct Detection
            elif isinstance(ir, SolidityCall) and ir.function.name in ["selfdestruct", "suicide"]:
                results_dict["calls_and_logic"].append({
                    "type": "destruct",
                    "details": "Contract Self-Destruct triggered",
                    "code": node_src
                })

            # Logic Constraints
            elif isinstance(ir, SolidityCall) and ir.function.name in ["require", "assert"]:
                 if set(ir.read).intersection(current_taint_set):
                    tainted_vars = self._get_tainted_vars_str(ir.read, current_taint_set)
                    results_dict["calls_and_logic"].append({
                        "type": "logic_check",
                        "details": f"{ir.function.name} depends on tainted data: {tainted_vars}",
                        "code": node_src
                    })

            # [NEW] Arithmetic Detection (SWC-101) - Heuristic
            elif isinstance(ir, Binary):
                # Note: Only flags if result is used in subsequent tainted flow (handled by prop), 
                # but we can log the operation itself if critical.
                pass

        # 3. Branching Logic
        if node.type == NodeType.IF:
             if set(node.variables_read).intersection(current_taint_set):
                 tainted_vars = self._get_tainted_vars_str(node.variables_read, current_taint_set)
                 results_dict["calls_and_logic"].append({
                        "type": "branching_logic",
                        "details": f"IF condition depends on tainted data: {tainted_vars}",
                        "code": node_src
                    })

    def _get_function_critical_ops(self, func, depth=0, max_depth=2) -> List[Dict]:
        """
        [Helper] Recursively gets critical ops from a function irrespective of taint.
        Used for Execution Context peeking.
        """
        ops = []
        if depth > max_depth or not func:
            return ops
        
        for node in func.nodes:
            # 1. State Writes
            for var in node.variables_written:
                if self._is_state_variable(var):
                    ops.append({
                        "op": "state_write",
                        "detail": f"Writes to {var.name}",
                        "location": f"[Inside {func.name}] Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                        "code": self._format_node(node)
                    })
            
            # 2. Events
            for ir in node.irs:
                if isinstance(ir, EventCall):
                    ops.append({
                        "op": "event",
                        "detail": f"Emits {ir.name}",
                        "location": f"[Inside {func.name}] Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                        "code": self._format_node(node)
                    })
                # 3. External Calls
                elif isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)):
                    dest = ir.destination if hasattr(ir, 'destination') else 'unknown'
                    ops.append({
                        "op": "external_call",
                        "detail": f"External call to {dest}",
                        "location": f"[Inside {func.name}] Line {node.source_mapping.lines[0] if node.source_mapping else '?'}",
                        "code": self._format_node(node)
                    })
                # 4. Recurse Internal
                elif isinstance(ir, InternalCall) and ir.function:
                    ops.extend(self._get_function_critical_ops(ir.function, depth + 1, max_depth))
                    
        return ops

    def _analyze_subsequent_context(self, start_node) -> List[Dict]:
        """
        [Updated] Scans for CRITICAL operations happening AFTER the start_node in the CFG.
        Now supports crossing function boundaries via InternalCall peeking.
        """
        context_ops = []
        visited = {start_node.node_id}
        queue = [start_node]
        
        seen_operations = set() 

        steps = 0
        max_steps = 20 # BFS depth limit for main CFG
        
        while queue and steps < max_steps:
            curr = queue.pop(0)
            steps += 1
            
            if curr != start_node:
                line = curr.source_mapping.lines[0] if curr.source_mapping else -1
                code_src = self._format_node(curr)

                # A. Direct State Writes
                has_write = False
                for var in curr.variables_written:
                    if self._is_state_variable(var):
                        op_sig = (line, "state_write", var.name)
                        if op_sig not in seen_operations:
                            context_ops.append({
                                "op": "state_write",
                                "detail": f"Writes to {var.name}",
                                "location": f"Line {line}",
                                "code": code_src
                            })
                            seen_operations.add(op_sig)
                            has_write = True
                
                # B. Calls (External & Internal Peeking)
                for ir in curr.irs:
                    # External Calls
                    if isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)):
                         if has_write and isinstance(ir, HighLevelCall): continue
                             
                         dest = ir.destination if hasattr(ir, 'destination') else 'unknown'
                         op_sig = (line, "external_call", str(dest))
                         if op_sig not in seen_operations:
                            context_ops.append({
                                "op": "external_call",
                                "detail": f"External call to {dest}",
                                "location": f"Line {line}",
                                "code": code_src
                            })
                            seen_operations.add(op_sig)
                    
                    # [NEW] Event Detection
                    elif isinstance(ir, EventCall):
                        op_sig = (line, "event", ir.name)
                        if op_sig not in seen_operations:
                            context_ops.append({
                                "op": "event",
                                "detail": f"Emits {ir.name}",
                                "location": f"Line {line}",
                                "code": code_src
                            })
                            seen_operations.add(op_sig)

                    # [NEW] Internal Call Peeking
                    elif isinstance(ir, InternalCall) and ir.function:
                        # Peek inside for side effects
                        inner_ops = self._get_function_critical_ops(ir.function)
                        for iop in inner_ops:
                            # Add with context note
                            iop["detail"] = f"[via {ir.function.name}] {iop['detail']}"
                            # Simple dedup based on detail+loc
                            uniq_key = f"{iop['location']}:{iop['detail']}"
                            if uniq_key not in seen_operations:
                                context_ops.append(iop)
                                seen_operations.add(uniq_key)

            for son in curr.sons:
                if son.node_id not in visited:
                    visited.add(son.node_id)
                    queue.append(son)
                    
        return context_ops

    def _deduplicate_impacts(self, impact_analysis: Dict):
        """
        [NEW] Removes redundant entries.
        Rule: If a 'code' in calls_and_logic matches 'source_code' in state_writes,
        it's likely a SafeMath library call wrapping the write. Remove the call.
        """
        # Collect source codes that caused a state write
        write_sources = set()
        for write in impact_analysis["state_writes"]:
            write_sources.add(write["source_code"])
            
        # Filter calls_and_logic
        unique_calls = []
        for call in impact_analysis["calls_and_logic"]:
            # If this call's code is exactly responsible for a state write, 
            # and it's a generic "HighLevel call", treat it as noise.
            if call["code"] in write_sources and "HighLevel call" in call["details"]:
                continue
            unique_calls.append(call)
            
        impact_analysis["calls_and_logic"] = unique_calls

    def run(self, file_path: str, contract_name: str, function_name: str, target_line_code: str):
        try:
            slither = Slither(file_path)
        except Exception as e:
            return {"error": f"Slither init failed: {e}"}

        contract = next((c for c in slither.contracts if c.name == contract_name), None)
        if not contract: return {"error": f"Contract {contract_name} not found"}
            
        candidate_functions = [f for f in contract.functions if f.name == function_name]
        if not candidate_functions: return {"error": f"Function {function_name} not found"}

        best_func_node = None
        best_func_score = -1.0
        best_debug_info = []
        selected_function = None

        for func in candidate_functions:
            if not func.nodes: continue
            node, score, debug = self.find_target_node(func, target_line_code)
            if score > best_func_score:
                best_func_score = score
                best_func_node = node
                best_debug_info = debug
                selected_function = func

        if not best_func_node or best_func_score < 0.35:
            valid_candidates = [d for d in best_debug_info if "Score: " in d]
            return {"error": "Target line not found", "debug": {"attempts": valid_candidates[:5]}}
        
        target_node = best_func_node
        function = selected_function

        # --- Analysis Start ---
        taint_set = set()
        taint_names = []
        for var in target_node.variables_read:
            taint_set.add(var)
            taint_names.append(var.name)
        for var in target_node.variables_written:
            taint_set.add(var)
            taint_names.append(var.name)

        # [REFACTOR] Renamed for clarity: Explicit/Implicit Taint Impacts
        taint_impact_analysis = {
            "state_writes": [], 
            "events": [],      
            "calls_and_logic": [],
            "implicit_state_writes": [],
            "implicit_calls": [],
            "implicit_events": []
        }

        # Process Target Node explicitly for Internal Calls
        for ir in target_node.irs:
            if isinstance(ir, InternalCall) and ir.function:
                tainted_indices = []
                for idx, arg in enumerate(ir.arguments):
                    if arg in taint_set or True: 
                         tainted_indices.append(idx)
                
                inner_impacts = self.analyze_internal_function(ir.function, tainted_indices)
                taint_impact_analysis["state_writes"].extend(inner_impacts["state_writes"])
                taint_impact_analysis["events"].extend(inner_impacts["events"])
                taint_impact_analysis["calls_and_logic"].extend(inner_impacts["calls_and_logic"])
        
        self._record_node_impact(target_node, taint_set, taint_impact_analysis, context_prefix="(Target Line) ")

        # Forward Taint Analysis
        worklist = list(target_node.sons)
        processed_ids = {target_node.node_id}
        tainted_if_nodes = set() 

        while worklist:
            curr = worklist.pop(0)
            if curr.node_id in processed_ids: continue
            processed_ids.add(curr.node_id)

            node_reads = set(curr.variables_read)
            is_tainted = bool(node_reads.intersection(taint_set))
            
            if is_tainted:
                if curr.type == NodeType.IF: tainted_if_nodes.add(curr)
                self._record_node_impact(curr, taint_set, taint_impact_analysis)

                if curr.variables_written:
                    for v in curr.variables_written: taint_set.add(v)
                
                for ir in curr.irs:
                    if isinstance(ir, InternalCall) and ir.function:
                        tainted_indices = []
                        for idx, arg in enumerate(ir.arguments):
                            if arg in taint_set: tainted_indices.append(idx)
                        if tainted_indices:
                            inner_impacts = self.analyze_internal_function(ir.function, tainted_indices)
                            taint_impact_analysis["state_writes"].extend(inner_impacts["state_writes"])
                            taint_impact_analysis["events"].extend(inner_impacts["events"])
                            taint_impact_analysis["calls_and_logic"].extend(inner_impacts["calls_and_logic"])

            for son in curr.sons:
                if son.node_id not in processed_ids:
                    worklist.append(son)

        if tainted_if_nodes:
            self._analyze_implicit_impacts(function, tainted_if_nodes, taint_impact_analysis)

        # [REFACTOR] Separate Context Lookahead
        execution_context_lookahead = self._analyze_subsequent_context(target_node)

        # Deduplicate Taint Results
        self._deduplicate_impacts(taint_impact_analysis)

        result = {
            "tool": "taint_propagation_scope_v3.5",
            "target_line": self._format_node(target_node),
            "function_analyzed": function.full_name,
            "taint_sources_tracked": list(set(taint_names)),
            "taint_impact_analysis": taint_impact_analysis,
            "execution_context_lookahead": execution_context_lookahead
        }
        
        return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True, help="Solidity file path")
    parser.add_argument("--contract", required=True, help="Contract name")
    parser.add_argument("--function", required=True, help="Function name")
    parser.add_argument("--target", required=True, help="Target line code snippet")
    
    args = parser.parse_args()
    
    tool = TaintPropagationScope()
    result = tool.run(args.file, args.contract, args.function, args.target)
    print(json.dumps(result, indent=2))