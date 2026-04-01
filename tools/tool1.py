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
        SolidityCall,
        InternalCall,
        LibraryCall
    )
    from slither.core.variables.state_variable import StateVariable
    from slither.core.variables.local_variable import LocalVariable
    from slither.core.declarations.solidity_variables import SolidityVariableComposed
except ImportError:
    pass

class LogicalConstraintExtractor:
    """
    Tool 1: Logical Constraint Extractor
    Step 1: Branch Sensitivity (分支敏感度)
    Step 2: Token-based Matching (基于Token的匹配)
    Step 3: Abstract Function Skipping (跳过抽象函数)
    Step 4: Merge Point Detection (汇合点检测)
    Step 5 & 6: Variable Definition & Write Tracking (变量定义与写入溯源)
    Step 7: Inter-procedural/Global Context (跨函数上下文分析)
    Step 8: Re-assignment Check (检查变量在约束后是否被修改 - 修复 Target 本身写入误报)
    """

    def __init__(self):
        pass

    def _get_canonical_condition(self, expression_str: str) -> str:
        s = expression_str.replace(" ", "")
        if s.startswith("require("): s = s[8:-1]
        elif s.startswith("assert("): s = s[7:-1]
        elif s.startswith("if("): s = s[3:-1]
        if s.startswith("(") and s.endswith(")"):
            s = s[1:-1]
        return s

    def _format_expression(self, node, expression_str: str, type_label: str, negated: bool = False) -> str:
        """Helper to format the output string."""
        clean_expr = expression_str.strip()
        
        final_expr = clean_expr
        if negated:
            final_expr = f"!({clean_expr})"

        if type_label == "if":
            return f"if({final_expr})"
        elif type_label == "require":
            return f"require({final_expr})" if not final_expr.startswith("require") else final_expr
        elif type_label == "assert":
            return f"assert({final_expr})" if not final_expr.startswith("assert") else final_expr
            
        return final_expr

    def get_node_info(self, node) -> tuple[bool, Optional[str], str]:
        if node.expression:
            expr_str = str(node.expression)
            if "require(" in expr_str:
                return True, expr_str, "require"
            if "assert(" in expr_str:
                return True, expr_str, "assert"

        for ir in node.irs:
            if isinstance(ir, SolidityCall):
                if ir.function.name == "require":
                    condition = str(node.expression) if node.expression else str(ir.arguments[0])
                    return True, condition, "require"
                if ir.function.name == "assert":
                    condition = str(node.expression) if node.expression else str(ir.arguments[0])
                    return True, condition, "assert"

        if node.type == NodeType.IF:
            return True, str(node.expression), "if"

        return False, None, "none"

    def _trace_variable_definitions(self, node, function, dominators_path: List, target_node=None) -> List[Dict[str, Any]]:
        """
        1. Find WHERE variables come from (Source).
        2. Check if variables are MODIFIED between this node and the target.
           * Excludes modifications at the target_node itself.
        """
        dependencies = []
        if not node: return dependencies

        contract = function.contract_declarer
        seen_vars = set()

        # Sort dominators to establish a timeline (approximate execution order)
        # We assume dominators_path contains the path from Root -> ... -> Node -> ... -> Target
        sorted_doms = sorted(dominators_path, key=lambda x: x.node_id)
        
        # Determine where the current node sits in the timeline
        try:
            current_node_index = sorted_doms.index(node)
            # The "future" path is everything after this node
            future_path = sorted_doms[current_node_index+1:]
        except ValueError:
            future_path = []

        for var in node.variables_read:
            if var.name in seen_vars:
                continue
            seen_vars.add(var.name)

            var_info = {"name": var.name}
            
            # --- Source Analysis (Where did it come from?) ---
            if var in contract.state_variables:
                var_info["source_type"] = "STATE_VARIABLE"
                writers = []
                for func in contract.functions:
                    if var in func.state_variables_written:
                        writers.append(func.full_name)
                var_info["modified_by_functions"] = writers[:5]
                if len(writers) > 5:
                    var_info["modified_by_functions"].append(f"... (+{len(writers)-5} others)")

            elif var in function.parameters:
                var_info["source_type"] = "FUNCTION_PARAMETER"

            elif isinstance(var, LocalVariable):
                var_info["source_type"] = "LOCAL_VARIABLE"
                var_info["last_assignment"] = "Unknown (Init)"
                
                # Reverse search in PREVIOUS dominators for last write
                past_doms = sorted_doms[:current_node_index]
                found_def = False
                for dom in reversed(past_doms):
                    if var in dom.variables_written:
                        line = dom.source_mapping.lines[0] if dom.source_mapping else "?"
                        snippet = str(dom.expression) if dom.expression else str(dom)
                        var_info["last_assignment"] = f"Line {line}: {snippet}"
                        found_def = True
                        break
                if not found_def:
                     var_info["last_assignment"] = "Declaration"

            elif isinstance(var, SolidityVariableComposed):
                var_info["source_type"] = "ENVIRONMENT_CONTEXT"
            else:
                var_info["source_type"] = "UNKNOWN"

            # --- [NEW] Re-assignment Check (Is it written LATER?) ---
            modifications = []
            for future_node in future_path:
                # FIX: Skip if the future node is the target node itself
                # We care about modifications happening *between* check and target
                if target_node and future_node == target_node:
                    continue

                if var in future_node.variables_written:
                    line = future_node.source_mapping.lines[0] if future_node.source_mapping else "?"
                    snippet = str(future_node.expression) if future_node.expression else str(future_node)
                    modifications.append(f"Line {line}: {snippet}")
            
            if modifications:
                var_info["is_written_after_check"] = True
                var_info["modification_points"] = modifications
            else:
                var_info["is_written_after_check"] = False
                var_info["modification_points"] = []

            dependencies.append(var_info)
            
        return dependencies

    def _deep_scan_internal(self, func, visited: Set[str], depth: int = 0) -> List[Dict]:
        results = []
        if depth > 3 or func.name in visited:
            return results
        
        visited.add(func.name)
        if not hasattr(func, 'nodes'): return results

        for node in func.nodes:
            is_guard, cond, g_type = self.get_node_info(node)
            if is_guard:
                # Internal calls don't have the main function's dominator path context easily available
                # We pass func.nodes as a fallback for local context
                deps = self._trace_variable_definitions(node, func, func.nodes)
                results.append({
                    "condition_raw": cond,
                    "type": g_type,
                    "source": self._format_expression(node, cond, g_type),
                    "dependencies": deps
                })
            
            for ir in node.irs:
                if isinstance(ir, InternalCall) and ir.function:
                    results.extend(self._deep_scan_internal(ir.function, visited, depth + 1))
        return results

    def scan_modifiers_and_internal_calls(self, function) -> tuple[List[Dict], Set[str]]:
        constraints = []
        found_logics = set()

        for modifier in function.modifiers:
            mod_data = {
                "expression": f"modifier: {modifier.name}",
                "type": "modifier",
                "dependencies": [] 
            }
            visited = set()
            internal_guards = self._deep_scan_internal(modifier, visited)
            
            detail_sources = []
            combined_deps = {} # Use dict for merging by name

            if internal_guards:
                for g in internal_guards:
                    detail_sources.append(g['source'])
                    found_logics.add(self._get_canonical_condition(g['condition_raw']))
                    
                    # Merge list of dependencies into dict to dedup
                    for dep in g.get('dependencies', []):
                        # Merge strategy: if one path shows modification, flag it
                        existing = combined_deps.get(dep['name'])
                        if existing:
                            if dep.get('is_written_after_check'):
                                existing['is_written_after_check'] = True
                                existing['modification_points'].extend(dep.get('modification_points', []))
                        else:
                            combined_deps[dep['name']] = dep
                
                mod_data['expression'] += f" => implies [{', '.join(detail_sources)}]"
                mod_data['dependencies'] = list(combined_deps.values())
            
            constraints.append(mod_data)
        return constraints, found_logics

    def _tokenize(self, code: str) -> Set[str]:
        return set(re.split(r'[^a-zA-Z0-9_]+', code)) - {''}

    def find_target_node(self, function, target_code: str):
        best_node = None
        best_score = 0.0
        
        target_tokens = self._tokenize(target_code)
        target_clean = target_code.replace(" ", "").replace(";", "")
        
        debug_candidates = []

        if not function.nodes:
            return None, 0.0, ["Function has no nodes (abstract?)"]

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

    def _can_reach(self, start_node, end_node) -> bool:
        if start_node == end_node:
            return True
        stack = [start_node]
        visited = set()
        while stack:
            curr = stack.pop()
            if curr.node_id in visited: continue
            visited.add(curr.node_id)
            if curr == end_node: return True
            for son in curr.sons:
                stack.append(son)
        return False

    def _extract_constraints_for_node(self, target_node, function):
        """
        Extracts constraints dominating the target_node within the function.
        Returns: (dominating_constraints, local_assertions)
        """
        dominating_constraints = [] 
        local_assertions = []
        seen_canonical_logic = set()

        # 1. Add Modifiers (Function level)
        modifiers, mod_logics = self.scan_modifiers_and_internal_calls(function)
        seen_canonical_logic.update(mod_logics)
        for mod in modifiers:
            dominating_constraints.append(mod)

        # 2. Traverse Dominator Tree
        if not target_node:
            return dominating_constraints, local_assertions

        # FIX: Deduplicate dominators. Some Slither versions might behave differently.
        # Include target_node to close the timeline.
        all_dominators = list(set(list(target_node.dominators) + [target_node]))
        all_dominators_set = set(all_dominators)

        for dom_node in target_node.dominators:
            if dom_node == target_node: continue 

            is_guard, cond, g_type = self.get_node_info(dom_node)
            
            if is_guard:
                canonical = self._get_canonical_condition(cond)
                
                negate_condition = False
                valid_constraint = True 

                if g_type == "if":
                    son_true = dom_node.son_true
                    son_false = dom_node.son_false
                    in_true = son_true in all_dominators_set
                    in_false = son_false in all_dominators_set

                    # 严格 BSV 逻辑：如果两个分支都能走到目标，则该分支无安全约束意义
                    if in_true and in_false:
                        valid_constraint = False 
                    elif in_true:
                        # 额外检查：确保 False 路径不会绕一圈又回到 True 路径
                        valid_constraint = not self._can_reach(son_false, son_true)
                        negate_condition = False
                    elif in_false:
                        # 确保 True 路径不会绕一圈又回到 False 路径
                        valid_constraint = not self._can_reach(son_true, son_false)
                        negate_condition = True
                    else:
                        valid_constraint = False
                
                if not valid_constraint:
                    continue

                if canonical in seen_canonical_logic and not negate_condition:
                    continue
                
                formatted_expr = self._format_expression(dom_node, cond, g_type, negated=negate_condition)
                
                is_duplicate = False
                for existing in dominating_constraints:
                    if existing['expression'] == formatted_expr:
                        is_duplicate = True
                        break
                if is_duplicate: continue

                if not negate_condition:
                    seen_canonical_logic.add(canonical)

                # --- DEPENDENCY TRACING & RE-ASSIGNMENT CHECK ---
                # We pass 'target_node' to explicitly exclude it from write checks
                deps_data = self._trace_variable_definitions(dom_node, function, all_dominators, target_node)

                constraint_obj = {
                    "expression": formatted_expr,
                    "type": g_type,
                    "dependencies": deps_data
                }

                if g_type == "assert":
                    local_assertions.append(constraint_obj)
                else:
                    dominating_constraints.append(constraint_obj)
            
            for ir in dom_node.irs:
                if isinstance(ir, InternalCall) and ir.function:
                     visited_internal = set()
                     internal_guards = self._deep_scan_internal(ir.function, visited_internal)
                     for g in internal_guards:
                         if g['condition_raw'] in seen_canonical_logic: continue
                         seen_canonical_logic.add(g['condition_raw'])
                         
                         dominating_constraints.append({
                             "expression": f"[from {ir.function.name}] {g['source']}",
                             "type": g['type'],
                             "dependencies": g.get('dependencies', [])
                         })
        
        return dominating_constraints, local_assertions

    def _backtrack_entry_points(self, current_func, visited_funcs: Set[str], depth: int = 0):
        """
        Recursively finds caller functions (public entry points).
        """
        results = []
        if depth > 2: 
            return results
        
        callers = []
        try:
            slither_obj = current_func.contract_declarer.slither
            for contract in slither_obj.contracts:
                for func in contract.functions:
                     if current_func in func.internal_calls:
                         callers.append(func)
        except Exception:
            pass
            
        if not callers and current_func.visibility in ['public', 'external']:
             pass 

        for caller in callers:
            if caller.full_name in visited_funcs: continue
            
            call_sites = []
            if caller.nodes:
                for node in caller.nodes:
                    for ir in node.irs:
                        if isinstance(ir, (InternalCall, SolidityCall)) and hasattr(ir, 'function') and ir.function == current_func:
                            call_sites.append(node)
            
            for site in call_sites:
                caller_constraints, _ = self._extract_constraints_for_node(site, caller)
                
                if caller.visibility in ['public', 'external']:
                    entry_point_data = {
                        "entry_point": caller.full_name,
                        "call_chain_constraints": caller_constraints
                    }
                    results.append(entry_point_data)
                
                new_visited = visited_funcs.copy()
                new_visited.add(caller.full_name)
                parent_results = self._backtrack_entry_points(caller, new_visited, depth + 1)
                
                for parent_res in parent_results:
                    parent_res['call_chain_constraints'].extend(caller_constraints)
                    results.append(parent_res)

        return results

    def run(self, file_path: str, contract_name: str, function_name: str, target_line_code: str):
        try:
            slither = Slither(file_path)
        except Exception as e:
            return {"error": f"Slither init failed: {e}"}

        contract = next((c for c in slither.contracts if c.name == contract_name), None)
        if not contract: return {"error": f"Contract {contract_name} not found"}
        
        candidate_functions = [f for f in contract.functions if f.name == function_name]
        if not candidate_functions:
            return {"error": f"Function {function_name} not found"}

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
            if valid_candidates:
                top_candidates = sorted(valid_candidates, key=lambda x: float(x.split('Score: ')[1][:-1]), reverse=True)[:5]
            else:
                top_candidates = best_debug_info

            return {
                "error": "Target line not found", 
                "debug": {
                    "best_score": best_func_score, 
                    "searched_functions": [f.name for f in candidate_functions],
                    "selected_function_implementation": selected_function.name if selected_function else "None",
                    "top_candidates": top_candidates,
                    "target_tokens": list(self._tokenize(target_line_code))
                }
            }

        target_node = best_func_node
        function = selected_function 

        # 1. Local Constraints (Inside the target function)
        dominating_constraints, local_assertions = self._extract_constraints_for_node(target_node, function)

        # 2. Cross-Function Constraints (Backtracking)
        cross_function_constraints = []
        if function.visibility in ['internal', 'private']:
            visited = set()
            visited.add(function.full_name)
            cross_function_constraints = self._backtrack_entry_points(function, visited)

        return {
            "tool": "logical_constraint_extractor_v13",
            "target_line_info": {
                "source_snippet": str(target_node.expression) if target_node.expression else str(target_node),
                "line_number": target_node.source_mapping.lines[0] if target_node.source_mapping else -1,
                "function_signature": function.full_name
            },
            "dominating_constraints": dominating_constraints, 
            "cross_function_constraints": cross_function_constraints,
            "local_assertions": local_assertions
        }

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True, help="Solidity file path")
    parser.add_argument("--contract", required=True, help="Contract name")
    parser.add_argument("--function", required=True, help="Function name")
    parser.add_argument("--target", required=True, help="Target line code snippet")
    args = parser.parse_args()
    
    extractor = LogicalConstraintExtractor()
    result = extractor.run(args.file, args.contract, args.function, args.target)
    print(json.dumps(result, indent=2))