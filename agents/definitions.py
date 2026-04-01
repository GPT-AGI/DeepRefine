# OpenAI Function Calling Schemas

def get_tool_schema(tool_name):
    """
    Returns the JSON schema for the specified tool.
    """
    base_schema = {
        "type": "function",
        "function": {
            "name": f"run_{tool_name}",
            "description": f"Analyzes the provided code snippet using {tool_name} to find specific vulnerabilities or properties.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_snippet": {
                        "type": "string",
                        "description": "The exact line of code or expression from the provided source code to analyze. Do not change indentation or spacing too much."
                    },
                    "reason": {
                         "type": "string",
                         "description": "Why you are choosing this snippet."
                    }
                },
                "required": ["target_snippet"]
            }
        }
    }
    
    descriptions = {
        "tool1": "Extracts logical constraints (require/assert/if conditions) dominating a target line, including variable dependency tracing, cross-function constraint analysis, and re-assignment checks to verify if vulnerabilities are properly protected.",
        "tool2": "Tracks taint propagation from a target line, analyzing data flow impact including state variable writes, event emissions, external calls, implicit control dependencies, and cross-function taint propagation to determine vulnerability exploitability and impact radius."
    }
    
    base_schema["function"]["description"] = descriptions.get(tool_name, "Static analysis tool")
    return base_schema