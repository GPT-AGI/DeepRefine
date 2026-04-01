import re

class SolidityContextExtractor:
    """
    A simple regex-based extractor to get function source code without Slither overhead 
    for the Pre-processing stage. 
    Robust enough for demo purposes.
    """
    @staticmethod
    def extract_function_source(file_path: str, contract_name: str, function_name: str) -> str:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except FileNotFoundError:
            return f"Error: File {file_path} not found."

        # 1. Find Contract Block
        # Regex to find `contract ContractName ... {`
        contract_pattern = re.compile(r'contract\s+' + re.escape(contract_name) + r'\s*(?:is\s+[\w,\s]+)?\s*\{')
        contract_match = contract_pattern.search(content)
        
        if not contract_match:
            return f"Error: Contract {contract_name} not found in {file_path}"

        # Use brace counting to find end of contract
        start_index = contract_match.end() - 1
        contract_body, _ = SolidityContextExtractor._extract_block(content, start_index)
        
        # 2. Find Function inside Contract Body
        # Regex for `function functionName(...) ... {`
        # Handling arguments and visibility keywords roughly
        func_pattern = re.compile(r'function\s+' + re.escape(function_name) + r'\s*\(')
        func_match = func_pattern.search(contract_body)
        
        if not func_match:
            # Try finding constructor if function_name matches contract_name
            if function_name == contract_name:
                 func_pattern = re.compile(r'function\s+' + re.escape(function_name) + r'\s*\(')
                 func_match = func_pattern.search(contract_body)
            
            if not func_match:
                return f"Error: Function {function_name} not found in contract {contract_name}"

        # Find the opening brace of the function
        # We search forward from the function definition start
        func_start_idx = func_match.start()
        brace_search_idx = func_start_idx
        opening_brace_idx = -1
        
        while brace_search_idx < len(contract_body):
            if contract_body[brace_search_idx] == '{':
                opening_brace_idx = brace_search_idx
                break
            if contract_body[brace_search_idx] == ';':
                # Abstract function or interface
                return contract_body[func_start_idx : brace_search_idx + 1]
            brace_search_idx += 1
            
        if opening_brace_idx == -1:
             return "Error: Function body not found (parse error)"

        full_func_src, _ = SolidityContextExtractor._extract_block(contract_body, opening_brace_idx)
        
        # Return the signature + body
        signature = contract_body[func_start_idx : opening_brace_idx].strip()
        return f"{signature} {full_func_src}"

    @staticmethod
    def _extract_block(text, start_index):
        """
        Extracts a block starting at `{` and ending at matching `}`.
        """
        open_braces = 0
        for i in range(start_index, len(text)):
            if text[i] == '{':
                open_braces += 1
            elif text[i] == '}':
                open_braces -= 1
                if open_braces == 0:
                    return text[start_index : i+1], i
        return text[start_index:], len(text)

# Test
if __name__ == "__main__":
    # Mock test
    pass