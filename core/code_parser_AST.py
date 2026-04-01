"""
AST-based Solidity Context Extractor
Uses py-solc-x to parse Solidity code and extract function source code.
More reliable and extensible than regex-based approach.
"""

import re
from typing import Optional
import solcx


class SolidityContextExtractorAST:
    """
    AST-based extractor to get function source code for the Pre-processing stage.
    Uses Solidity compiler to generate accurate AST for reliable extraction.
    """
    
    @staticmethod
    def _parse_to_ast(file_path: str):
        """
        Parse Solidity file to AST using solc compiler.
        Returns the AST root node.
        """
        try:
            # Read source code
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            # Install and set up solc compiler if needed
            solcx.install_solc('0.8.0')
            solcx.set_solc_version('0.8.0')
            
            # Compile to get AST only (no optimization for speed)
            output = solcx.compile_source(
                f"contract Temp {{ /* placeholder */ }}",
                output_values=["ast-compact-json"],
                solc_version='0.8.0'
            )
            
            # For actual file parsing, we need to use compile_standard or compile_files
            # Let's use compile_files approach
            compiled = solcx.compile_files(
                [file_path],
                output_values=["ast-compact-json"],
                solc_version='0.8.0'
            )
            
            # Get AST from compilation result
            # compiled is a dict with keys like "<stdin>:ContractName"
            ast_list = [result['ast'] for result in compiled.values() if 'ast' in result]
            
            if not ast_list:
                return None
                
            return ast_list[0]
            
        except Exception as e:
            print(f"Error parsing AST: {e}")
            return None
    
    @staticmethod
    def _find_contract_in_ast(ast_node: dict, contract_name: str) -> Optional[dict]:
        """
        Recursively search for a contract by name in the AST.
        Returns the contract node if found.
        """
        if not isinstance(ast_node, dict):
            return None
        
        # Check if this is a ContractDefinition node
        if ast_node.get('nodeType') == 'ContractDefinition':
            if ast_node.get('name') == contract_name:
                return ast_node
        
        # Recursively search in children
        for key, value in ast_node.items():
            if isinstance(value, dict):
                result = SolidityContextExtractorAST._find_contract_in_ast(value, contract_name)
                if result:
                    return result
            elif isinstance(value, list):
                for item in value:
                    result = SolidityContextExtractorAST._find_contract_in_ast(item, contract_name)
                    if result:
                        return result
        
        return None
    
    @staticmethod
    def _find_function_in_contract(contract_node: dict, function_name: str) -> Optional[dict]:
        """
        Find a function by name within a contract's AST node.
        Handles both regular functions and constructors.
        """
        nodes = contract_node.get('nodes', [])
        
        for node in nodes:
            # Handle regular functions
            if node.get('nodeType') == 'FunctionDefinition':
                if node.get('name') == function_name:
                    return node
            
            # Handle constructor
            if node.get('nodeType') == 'FunctionDefinition' and node.get('kind') == 'constructor':
                # Constructor name matches contract name in older Solidity versions
                # In newer versions, constructor has no name
                if function_name == contract_node.get('name'):
                    return node
        
        return None
    
    @staticmethod
    def _extract_source_by_location(source_code: str, src_location: str) -> str:
        """
        Extract source code from location string.
        Location format: "start:length:file_id"
        """
        if not src_location:
            return ""
        
        try:
            parts = src_location.split(':')
            start = int(parts[0])
            length = int(parts[1])
            return source_code[start:start + length]
        except (IndexError, ValueError):
            return ""
    
    @staticmethod
    def extract_function_source(file_path: str, contract_name: str, function_name: str) -> str:
        """
        Extract function source code using AST-based approach.
        
        Args:
            file_path: Path to the Solidity source file
            contract_name: Name of the contract
            function_name: Name of the function
            
        Returns:
            Complete function source code including signature and body
        """
        try:
            # Read source code
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
        except FileNotFoundError:
            return f"Error: File {file_path} not found."
        
        # Parse AST
        ast_node = SolidityContextExtractorAST._parse_to_ast(file_path)
        
        if not ast_node:
            return f"Error: Failed to parse AST for {file_path}"
        
        # Find contract
        contract_node = SolidityContextExtractorAST._find_contract_in_ast(ast_node, contract_name)
        
        if not contract_node:
            return f"Error: Contract {contract_name} not found in AST"
        
        # Find function in contract
        function_node = SolidityContextExtractorAST._find_function_in_contract(contract_node, function_name)
        
        if not function_node:
            # Try as fallback: use regex approach if AST fails to find
            # This handles edge cases like function overloading or complex scenarios
            return f"Error: Function {function_name} not found in contract {contract_name}"
        
        # Extract function source using src location
        func_src_location = function_node.get('src')
        if not func_src_location:
            return "Error: Function source location not found in AST"
        
        func_source = SolidityContextExtractorAST._extract_source_by_location(
            source_code, func_src_location
        )
        
        return func_source.strip()


# Alternative lightweight implementation using pure Python AST-like parsing
class SolidityContextExtractorLight:
    """
    A lightweight AST-like extractor that parses Solidity code structure
    without requiring full solc compilation.
    Uses tokenization and structural analysis instead of full AST.
    """
    
    @staticmethod
    def extract_function_source(file_path: str, contract_name: str, function_name: str) -> str:
        """
        Extract function source using improved structural parsing.
        More robust than regex but lighter than full AST.
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except FileNotFoundError:
            return f"Error: File {file_path} not found."
        
        # Token-level parsing to find contracts and functions
        lines = content.split('\n')
        
        # Find contract block with better error handling
        contract_start = -1
        contract_end = -1
        brace_count = 0
        in_contract = False
        found_correct_contract = False
        
        for i, line in enumerate(lines):
            if not in_contract:
                # Look for contract definition
                # Pattern: contract Name [is ...] {
                contract_match = re.search(
                    r'\bcontract\s+' + re.escape(contract_name) + 
                    r'\s*(?:is\s+[\w,\s]+)?\s*\{', 
                    line
                )
                if contract_match:
                    in_contract = True
                    contract_start = i
                    brace_count = line.count('{') - line.count('}')
                    
                    # Single-line contract (rare but possible)
                    if brace_count == 0:
                        found_correct_contract = True
                        break
            else:
                # Track braces to find contract end
                brace_count += line.count('{') - line.count('}')
                
                if brace_count == 0:
                    contract_end = i
                    found_correct_contract = True
                    break
        
        if not found_correct_contract:
            return f"Error: Contract {contract_name} not found in {file_path}"
        
        # Extract contract body
        if contract_end == -1:
            contract_body = '\n'.join(lines[contract_start:])
        else:
            contract_body = '\n'.join(lines[contract_start:contract_end + 1])
        
        # Find function in contract body
        # Pattern: function functionName(...) [visibility] [stateMutability] [modifier...] [returns...]
        func_pattern = re.compile(
            r'\bfunction\s+' + re.escape(function_name) + r'\s*\('
        )
        
        func_match = func_pattern.search(contract_body)
        
        if not func_match:
            # Try constructor
            if function_name == contract_name:
                constructor_pattern = re.compile(r'\bconstructor\s*\(')
                func_match = constructor_pattern.search(contract_body)
            
            if not func_match:
                return f"Error: Function {function_name} not found in contract {contract_name}"
        
        # Find function body using brace counting from function start
        func_start_idx = func_match.start()
        func_body_lines = contract_body[func_start_idx:].split('\n')
        
        opening_brace_line = -1
        func_brace_count = 0
        
        for i, line in enumerate(func_body_lines):
            # Find opening brace
            if opening_brace_line == -1:
                if '{' in line:
                    opening_brace_line = i
                    func_brace_count += line.count('{') - line.count('}')
            else:
                func_brace_count += line.count('{') - line.count('}')
                if func_brace_count == 0:
                    # Found function end
                    func_source = '\n'.join(func_body_lines[:i + 1])
                    return func_source.strip()
        
        # Handle case where function spans to end of contract
        if opening_brace_line != -1:
            return contract_body[func_start_idx:].strip()
        
        # Abstract function or function without body
        # Find semicolon after function definition
        semicolon_idx = contract_body.find(';', func_start_idx)
        if semicolon_idx != -1:
            # Check if there's a brace before semicolon
            next_brace = contract_body.find('{', func_start_idx)
            if next_brace == -1 or next_brace > semicolon_idx:
                return contract_body[func_start_idx:semicolon_idx + 1].strip()
        
        return "Error: Function body not found (parse error)"


# Export main class
__all__ = ['SolidityContextExtractorAST', 'SolidityContextExtractorLight']
