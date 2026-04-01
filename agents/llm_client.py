import json
import os
import requests
import time
import random

class LLMClient:
    def __init__(self, api_key=None, model="openai/gpt-5", mock_mode=False, base_url="https://openrouter.ai/api/v1", temperature: float = 0):
        self.api_key = api_key
        self.model = model
        self.mock_mode = mock_mode
        self.base_url = base_url
        self.temperature = temperature
        
        # Retry Configuration
        self.max_retries = 5
        self.base_delay = 2 # seconds

    def chat_completion(self, messages, tools=None):
        """
        Performs a chat completion with robust error handling and retries.
        """
        if self.mock_mode:
            return self._mock_response(messages, tools)
        
        if not self.api_key:
            raise ValueError("API Key is required for real mode.")

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
            # "HTTP-Referer": "https://github.com/SmartContractAuditor", 
            # "X-Title": "SmartContract SAST Agent"
        }

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        # --- RETRY LOOP ---
        for attempt in range(0, self.max_retries):
            try:
                # Debug print only for first attempt to keep logs clean
                # if attempt == 0:
                #     print(f"   [LLMClient] Sending request to {self.model}...")

                response = requests.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=60 # Extended timeout for slower models
                )
                
                # 1. Handle Rate Limits (429) and Server Errors (5xx)
                if response.status_code == 429 or response.status_code >= 500:
                    # Calculate Exponential Backoff + Jitter
                    # Delay: 2s, 4s, 8s, 16s... + random(0-1s)
                    delay = (self.base_delay * (2 ** attempt)) + random.uniform(0, 1.0)
                    
                    print(f"   ! [LLMClient] API Error {response.status_code}. Retrying in {delay:.2f}s (Attempt {attempt+1}/{self.max_retries})...")
                    time.sleep(delay)
                    continue
                
                # 2. Raise for other HTTP errors (400, 401, 403) - usually non-retryable
                response.raise_for_status()
                
                # 3. Success
                data = response.json()
                
                if "choices" not in data or len(data["choices"]) == 0:
                     print(f"   ! [LLMClient] Empty response from API: {data}")
                     return {"role": "assistant", "content": "Error: Empty response from API."}

                choice = data["choices"][0]
                message = choice["message"]

                result = {
                    "role": message["role"],
                    "content": message.get("content"),
                    "tool_calls": message.get("tool_calls") 
                }
                return result

            except requests.exceptions.RequestException as e:
                # Handle Network Errors (Connection reset, DNS failure, etc.)
                delay = (self.base_delay * (2 ** attempt)) + random.uniform(0, 1.0)
                print(f"   ! [LLMClient] Network Error: {e}. Retrying in {delay:.2f}s...")
                time.sleep(delay)
            
            except Exception as e:
                print(f"   ! [LLMClient] Unexpected Error: {e}")
                # Non-retryable unknown error
                break
        
        # If we exit the loop, retries failed
        return {"role": "assistant", "content": "Error: Max retries reached or unrecoverable error calling LLM API."}

    def _mock_response(self, messages, tools):
        """
        Legacy Mock logic kept for fallback testing.
        """
        last_msg = messages[-1]
        content = last_msg['content']
        time.sleep(0.5)

        if "tool4" in str(tools) and "ownerRecoverTokens" in content:
            return {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_mock_123",
                    "function": {
                        "name": "run_tool4",
                        "arguments": json.dumps({
                            "finding_index": 0,
                            "target_snippet": "token.transfer(_beneficiary, _tokensRemaining)",
                            "reason": "External call."
                        })
                    }
                }]
            }
        return {"role": "assistant", "content": json.dumps({"verdicts": [{"finding_index": 0, "result": "FP", "think": "Mock verdict."}]})}