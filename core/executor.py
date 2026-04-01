import subprocess
import json
import os
from core.solc_manager import SolcVersionManager

class ToolExecutor:
    def __init__(self, base_dir="."):
        self.base_dir = base_dir

    @staticmethod
    def normalize_function_name(function_input: str) -> str:
        """
        Normalize function input to pure function name.
        Converts function signatures like "setAllowance(address,uint256)" to "setAllowance"
        Pure function names like "setAllowance" remain unchanged.
        """
        if not function_input:
            return function_input

        # Find the opening parenthesis and extract everything before it
        paren_index = function_input.find('(')
        if paren_index != -1:
            return function_input[:paren_index].strip()
        else:
            return function_input.strip()

    def execute_tool(self, tool_name: str, file_path: str, contract: str, function: str, target: str, solc_path: str = None) -> dict:
        tool_script = os.path.join(self.base_dir, "tools", f"{tool_name}.py")

        if not os.path.exists(tool_script):
            return {"error": f"Tool script {tool_name}.py not found"}

        # Normalize function name to handle both pure names and signatures
        normalized_function = self.normalize_function_name(function)

        cmd = [
            "python", tool_script,
            "--file", file_path,
            "--contract", contract,
            "--function", normalized_function,
            "--target", target
        ]

        env = os.environ.copy()
        
        current_version = "0.4.24"
        if solc_path:
            # Extract version from path string for tracking
            import re
            match = re.search(r'solc-([0-9]+\.[0-9]+\.[0-9]+)', solc_path)
            if match:
                current_version = match.group(1)
                # [NEW] Also set SOLC_VERSION for solc-select wrapper compatibility
                env["SOLC_VERSION"] = current_version
                
            env["SOLC"] = solc_path
            
        max_retries = 3 
        
        for attempt in range(max_retries + 1):
            try:
                result = subprocess.run(
                    cmd, 
                    capture_output=True, 
                    text=True, 
                    timeout=90, 
                    env=env 
                )
                
                if result.returncode == 0:
                    try:
                        return json.loads(result.stdout)
                    except json.JSONDecodeError:
                        return {
                            "error": "Invalid JSON output from tool",
                            "raw_output": result.stdout
                        }

                error_msg = result.stdout + result.stderr
                
                # Keywords indicating Solc version issues
                if any(x in error_msg for x in ["Invalid compilation", "Expected identifier", "ParserError", "Slither init failed"]):
                    
                    if attempt < max_retries:
                        next_version = SolcVersionManager.get_next_version(current_version, attempt_count=attempt+1)
                        
                        if next_version and next_version != current_version:
                            print(f"   ! [Executor] Tool failed with {current_version}. Auto-upgrading to {next_version} (Retry {attempt+1})...")
                            
                            new_solc_path = SolcVersionManager.get_solc_path(next_version)
                            env["SOLC"] = new_solc_path
                            env["SOLC_VERSION"] = next_version # Update version env too
                            
                            # [DEBUG PRINT] Retry Path
                            print(f"   [Executor] Retry SOLC Path:   {new_solc_path}")
                            
                            current_version = next_version
                            continue 
                        else:
                            print(f"   ! [Executor] Compilation failed. No suitable higher version found after {current_version}.")
                            break
                
                return {
                    "error": f"Tool execution failed: {error_msg[:500]}", 
                    "stderr": result.stderr,
                    "stdout": result.stdout
                }

            except subprocess.TimeoutExpired:
                return {"error": "Tool execution timed out"}
            except Exception as e:
                return {"error": str(e)}
                
        return {"error": "Tool execution failed after retries."}