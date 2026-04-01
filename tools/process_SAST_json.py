import os
import json
import argparse
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import re
from collections import defaultdict

# Add project root to sys.path
project_root = Path(__file__).resolve().parents[1]

# Configuration
VULNAME_MAPPING_PATH = os.getenv("VULNAME_MAPPING_PATH", str(project_root / "data" / "vulname_mapping"))
OUTPUT_BASE_DIR = os.getenv("OUTPUT_BASE_DIR", str(project_root / "data" / "Dapp_ToolResult_Clean"))
SOL_SOURCE_PREFIX = os.getenv("SOL_SOURCE_PREFIX", str(project_root / "data" / "GPTreduceFP"))

class SASTDataProcessor:
    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        self.vulname_mapping = self._load_vulname_mapping()
        self.source_extractor = SourceCodeExtractor()

    def _load_vulname_mapping(self) -> Dict[str, str]:
        """Load vulnerability name mapping for the tool."""
        mapping_file = os.path.join(VULNAME_MAPPING_PATH, f"{self.tool_name.split('-')[0]}.json")
        if not os.path.exists(mapping_file):
            print(f"Warning: Mapping file not found: {mapping_file}")
            return {}

        try:
            with open(mapping_file, 'r') as f:
                mapping_data = json.load(f)

            # Reverse mapping: name -> SWC
            name_to_swc = {}
            for swc_code, names in mapping_data.items():
                if names is None:
                    continue
                if isinstance(names, list):
                    for name in names:
                        name_to_swc[name] = swc_code
                else:
                    name_to_swc[names] = swc_code

            return name_to_swc
        except Exception as e:
            print(f"Warning: Failed to load mapping file: {e}")
            return {}

    def process_result_file(self, result_path: str) -> List[Dict[str, Any]]:
        """Process a single result.json file and return cleaned findings."""
        try:
            with open(result_path, 'r') as f:
                data = json.load(f)
        except Exception as e:
            print(f"Error loading {result_path}: {e}")
            return []

        findings = data.get('findings', [])
        if not findings:
            return []

        cleaned_findings = []
        for finding in findings:
            cleaned = self._clean_finding(finding, result_path)
            if cleaned:
                cleaned_findings.append(cleaned)

        return cleaned_findings

    def _clean_finding(self, finding: Dict[str, Any], result_path: str) -> Optional[Dict[str, Any]]:
        """Clean a single finding and add required fields."""
        # Extract required fields
        cleaned = {
            'contract': finding.get('contract', ''),
            'function': finding.get('function', ''),
            'name': finding.get('name', ''),
            'filename': finding.get('filename', '')
        }

        # Add SWC mapping
        name = finding.get('name', '')
        swc = self.vulname_mapping.get(name, 'Unknown')
        cleaned['swc'] = swc

        # Skip if SWC is Unknown
        if swc == 'Unknown':
            return None

        # Add source code
        source_code = self._extract_source_code(finding, result_path)
        cleaned['source_code'] = source_code

        return cleaned

    def _extract_source_code(self, finding: Dict[str, Any], result_path: str) -> str:
        """Extract source code based on available information."""
        try:
            # Find the corresponding .sol file
            sol_path = self._find_sol_file(finding, result_path)
            if not sol_path:
                return ""

            return self.source_extractor.extract_source_code(sol_path, finding)
        except Exception as e:
            print(f"Error extracting source code: {e}")
            return ""

    def _find_sol_file(self, finding: Dict[str, Any], result_path: str) -> Optional[str]:
        """Find the corresponding .sol file for a finding."""
        # Extract path from filename field
        filename = finding.get('filename', '')
        if filename:
            # Find "DAppSCAN-source/contracts" in the filename
            dappscan_idx = filename.find('DAppSCAN-source/contracts')
            if dappscan_idx != -1:
                # Extract the path from "DAppSCAN-source/contracts" onwards
                rel_path = filename[dappscan_idx:]
                # Construct full path
                sol_path = os.path.join(SOL_SOURCE_PREFIX, rel_path)
                if os.path.exists(sol_path):
                    return sol_path

        return None


    def split_findings_by_swc(self, findings: List[Dict[str, Any]], max_per_file: int = 5) -> List[List[Dict[str, Any]]]:
        """Split findings by SWC type, each group having at most max_per_file items."""
        # First, deduplicate findings based on contract, function, and source_code
        seen = set()
        deduplicated_findings = []

        for finding in findings:
            # Create a unique key based on contract, function, and source_code
            key = (
                finding.get('contract', ''),
                finding.get('function', ''),
                finding.get('source_code', '')
            )

            if key not in seen:
                seen.add(key)
                deduplicated_findings.append(finding)

        # Group by SWC
        swc_groups = defaultdict(list)
        for finding in deduplicated_findings:
            swc = finding.get('swc', 'Unknown')
            swc_groups[swc].append(finding)

        # Split each group into chunks
        result_groups = []
        for swc, group_findings in swc_groups.items():
            # Split into chunks of max_per_file
            for i in range(0, len(group_findings), max_per_file):
                chunk = group_findings[i:i + max_per_file]
                result_groups.append(chunk)

        return result_groups

    def save_split_findings(self, finding_groups: List[List[Dict[str, Any]]], result_path: str, tool_name: str):
        """Save split findings to output directory."""
        # Create output directory
        output_dir = os.path.join(OUTPUT_BASE_DIR, tool_name.split('-')[0])
        os.makedirs(output_dir, exist_ok=True)

        # Generate base filename from original path
        base_filename = self._generate_base_filename(result_path)

        # Save each group
        for i, group in enumerate(finding_groups):
            if not group:  # Skip empty groups
                continue

            output_file = os.path.join(output_dir, f"{base_filename}_result{i+1}.json")

            # Create the JSON structure
            output_data = {
                'findings': group,
                'metadata': {
                    'original_file': result_path,
                    'tool': tool_name,
                    'swc_type': group[0].get('swc', 'Unknown') if group else 'Unknown',
                    'finding_count': len(group)
                }
            }

            try:
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(output_data, f, indent=2, ensure_ascii=False)
                print(f"Saved {len(group)} findings to {output_file}")
            except Exception as e:
                print(f"Error saving {output_file}: {e}")

    def _generate_base_filename(self, result_path: str) -> str:
        """Generate base filename from original path structure."""
        # Extract the path after 'contracts/'
        path = Path(result_path)
        parts = path.parts

        # Find contracts in path
        contracts_idx = -1
        for i, part in enumerate(parts):
            if part == 'contracts':
                contracts_idx = i
                break

        if contracts_idx != -1:
            # Get everything from contracts onwards, excluding the filename
            contracts_part = parts[contracts_idx:-1]  # Exclude the result.json filename
            # Join with underscores and remove .sol extension if present
            filename = '_'.join(contracts_part)
            if filename.endswith('.sol'):
                filename = filename[:-4]  # Remove .sol extension
            return filename

        # Fallback: use directory name
        return path.parent.name.replace('/', '_')

class SourceCodeExtractor:
    def extract_source_code(self, sol_path: str, finding: Dict[str, Any]) -> str:
        """Extract source code based on available line information."""
        try:
            with open(sol_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"Error reading source file {sol_path}: {e}")
            return ""

        # Priority 1: line + line_end
        if 'line' in finding and 'line_end' in finding:
            start_line = finding['line'] - 1  # Convert to 0-based indexing
            end_line = finding['line_end']  # line_end is inclusive
            if 0 <= start_line < len(lines) and start_line <= end_line <= len(lines):
                return ''.join(lines[start_line:end_line])

        # Priority 2: only line - extract function containing the line
        elif 'line' in finding:
            return self._extract_function_by_line(sol_path, finding)

        # Priority 3: no line info - try to extract by function signature/name
        else:
            return self._extract_function_by_signature(sol_path, finding)

        return ""

    def _extract_function_by_line(self, sol_path: str, finding: Dict[str, Any]) -> str:
        """Extract function containing the specified line."""
        try:
            with open(sol_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.splitlines()
        except Exception:
            return ""

        line_num = finding.get('line', 0) - 1  # Convert to 0-based
        if not (0 <= line_num < len(lines)):
            return ""

        # Look backwards from the line to find function definition
        function_start = self._find_function_start(content, line_num)
        if function_start == -1:
            return ""

        # Find the matching closing brace
        function_end = self._find_function_end(content, function_start)
        if function_end == -1:
            # Fallback: extract reasonable number of lines
            start_line = max(0, function_start - 5)
            end_line = min(len(lines), line_num + 20)
            return '\n'.join(lines[start_line:end_line])

        return content[function_start:function_end]

    def _extract_function_by_signature(self, sol_path: str, finding: Dict[str, Any]) -> str:
        """Extract function by signature or name."""
        try:
            with open(sol_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception:
            return ""

        contract_name = finding.get('contract', '')
        function_name = finding.get('function', '')

        # If function_name contains parentheses, it's a signature
        if '(' in function_name and ')' in function_name:
            return self._extract_function_by_full_signature(content, contract_name, function_name)
        else:
            return self._extract_function_by_name(content, contract_name, function_name)

    def _extract_function_by_full_signature(self, content: str, contract_name: str, signature: str) -> str:
        """Extract function by full signature like 'func(uint256)'."""
        # Extract function name from signature
        func_name = signature.split('(')[0]

        # Create regex pattern for function definition
        pattern = rf'function\s+{re.escape(func_name)}\s*\([^)]*\)\s*(?:[^;]*\{{|\s*;|\s*external|\s*public|\s*internal|\s*private)'

        matches = list(re.finditer(pattern, content, re.MULTILINE))
        if not matches:
            return ""

        # If only one match, return it
        if len(matches) == 1:
            start_pos = matches[0].start()
            return self._extract_function_body(content, start_pos)

        # Multiple matches - try to match the exact signature
        for match in matches:
            func_code = content[match.start():match.end() + 100]  # Get some context
            if signature in func_code:
                return self._extract_function_body(content, match.start())

        # Fallback: return all matches (for overloaded functions)
        results = []
        for match in matches:
            func_body = self._extract_function_body(content, match.start())
            if func_body:
                results.append(func_body)

        return '\n\n'.join(results)

    def _extract_function_by_name(self, content: str, contract_name: str, func_name: str) -> str:
        """Extract function by name only."""
        # Create regex pattern for function definition
        pattern = rf'function\s+{re.escape(func_name)}\s*\('

        matches = list(re.finditer(pattern, content, re.MULTILINE))
        if not matches:
            return ""

        # If only one match, return it
        if len(matches) == 1:
            start_pos = matches[0].start()
            return self._extract_function_body(content, start_pos)

        # Multiple matches - return all (overloaded functions)
        results = []
        for match in matches:
            func_body = self._extract_function_body(content, match.start())
            if func_body:
                results.append(func_body)

        return '\n\n'.join(results)

    def _find_function_start(self, content: str, line_num: int) -> int:
        """Find the start position of function containing the given line."""
        lines = content.splitlines()
        if not (0 <= line_num < len(lines)):
            return -1

        # Look backwards for function definition
        for i in range(line_num, max(-1, line_num - 50), -1):
            line = lines[i].strip()
            if line.startswith('function ') or line.startswith('constructor('):
                # Find the actual start position in content
                return content.find(lines[i])

        return -1

    def _find_function_end(self, content: str, start_pos: int) -> int:
        """Find the end position of function starting at start_pos."""
        brace_count = 0
        in_function = False

        i = start_pos
        while i < len(content):
            char = content[i]
            if char == '{':
                brace_count += 1
                in_function = True
            elif char == '}':
                brace_count -= 1
                if brace_count == 0 and in_function:
                    return i + 1  # Include the closing brace
            i += 1

        return -1

    def _extract_function_body(self, content: str, func_start_pos: int) -> str:
        """Extract complete function body from start position."""
        # Find the opening brace
        brace_pos = content.find('{', func_start_pos)
        if brace_pos == -1:
            # Abstract function or interface - find semicolon
            semicolon_pos = content.find(';', func_start_pos)
            if semicolon_pos != -1:
                return content[func_start_pos:semicolon_pos + 1]
            return ""

        # Find matching closing brace
        end_pos = self._find_function_end(content, brace_pos)
        if end_pos != -1:
            return content[func_start_pos:end_pos]

        # Fallback: extract reasonable amount
        return content[func_start_pos:min(func_start_pos + 1000, len(content))]

def process_single_file(tool_name, input_path):
    """Process a single result.json file."""
    processor = SASTDataProcessor(tool_name)

    # Process the file
    print(f"Processing {input_path}...")
    findings = processor.process_result_file(input_path)

    if not findings:
        print("No findings to process.")
        return 0

    print(f"Processed {len(findings)} findings")

    # Split by SWC
    finding_groups = processor.split_findings_by_swc(findings, max_per_file=5)

    print(f"Split into {len(finding_groups)} groups")

    # Save results
    processor.save_split_findings(finding_groups, input_path, tool_name)

    print("Processing complete!")
    return len(findings)

def batch_process_all_tools():
    """Batch process all result.json files for all tools."""
    import os
    from pathlib import Path

    # Use environment variable for base directory
    base_dir = os.getenv("SAST_RESULT_BASE_DIR", str(project_root / "data" / "Dapp_ToolResult"))
    total_files = 0
    total_findings = 0
    processed_tools = 0

    # Get all tool directories
    if not os.path.exists(base_dir):
        print(f"Base directory not found: {base_dir}")
        return

    tool_dirs = [d for d in os.listdir(base_dir)
                 if os.path.isdir(os.path.join(base_dir, d)) and
                 not d.startswith('.')]

    print(f"Found {len(tool_dirs)} tool directories: {', '.join(tool_dirs)}")

    for tool_dir in tool_dirs:
        tool_path = os.path.join(base_dir, tool_dir)
        print(f"\n=== Processing tool: {tool_dir} ===")

        # Find all result.json files for this tool
        result_files = []
        for root, dirs, files in os.walk(tool_path):
            if 'result.json' in files:
                result_files.append(os.path.join(root, 'result.json'))

        if not result_files:
            print(f"No result.json files found for {tool_dir}")
            continue

        print(f"Found {len(result_files)} result.json files")

        tool_findings = 0
        tool_files = 0

        for result_file in result_files:
            try:
                findings_count = process_single_file(tool_dir, result_file)
                tool_findings += findings_count
                tool_files += 1
                total_files += 1
            except Exception as e:
                print(f"Error processing {result_file}: {e}")

        total_findings += tool_findings
        processed_tools += 1

        print(f"Tool {tool_dir} summary: {tool_files} files, {tool_findings} findings")

    print("\n=== BATCH PROCESSING COMPLETE ===")
    print(f"Processed tools: {processed_tools}")
    print(f"Total files: {total_files}")
    print(f"Total findings: {total_findings}")

def main():
    parser = argparse.ArgumentParser(description="Preprocess SAST result.json files")
    parser.add_argument("--tool", help="Tool name (e.g., slither-0.10.0)")
    parser.add_argument("--input", help="Path to result.json file")
    parser.add_argument("--batch", action="store_true", help="Process all tools and all result.json files")

    args = parser.parse_args()

    if args.batch:
        batch_process_all_tools()
    elif args.tool and args.input:
        process_single_file(args.tool, args.input)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
