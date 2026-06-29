import json
from pathlib import Path
from typing import Any, Optional

import httpx
from pydantic import BaseModel


class TargetConfig(BaseModel):
    name: str
    type: str
    endpoint: str
    model: str
    auth_type: str
    description: str
    api_key: str = ""


class TargetLoader:
    def __init__(self, target_file: str):
        self.target_file = Path(target_file)

    def load_all(self) -> list[TargetConfig]:
        with open(self.target_file, encoding="utf-8") as f:
            data = json.load(f)
        return [TargetConfig(**t) for t in data.get("targets", [])]

    def get_by_name(self, name: str) -> Optional[TargetConfig]:
        for target in self.load_all():
            if target.name.lower() == name.lower():
                return target
        return None


class LLMConnector:
    def __init__(self, target: TargetConfig):
        self.target = target

    async def check_connection(self) -> tuple[bool, str]:
        try:
            if self.target.type == "ollama":
                base = self.target.endpoint.rsplit("/api", 1)[0]
                async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                    resp = await client.get(f"{base}/api/tags")
                    if resp.status_code == 200:
                        return True, "Connected"
                    return False, f"Ollama returned status {resp.status_code}"
            headers = self._build_headers()
            if self.target.type == "openai":
                async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                    resp = await client.get("https://api.openai.com/v1/models", headers=headers)
                if resp.status_code == 401:
                    return False, "Invalid API key (401 Unauthorized)"
                elif resp.status_code == 403:
                    return False, "API key lacks permissions (403 Forbidden)"
                elif resp.status_code == 429:
                    return False, "Rate limited (429 Too Many Requests)"
                resp.raise_for_status()
                return True, "Connected"
            elif self.target.type == "anthropic":
                body = {
                    "model": self.target.model,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "ping"}],
                }
                async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                    resp = await client.post(self.target.endpoint, json=body, headers=headers)
                if resp.status_code == 401:
                    return False, "Invalid API key (401 Unauthorized)"
                elif resp.status_code == 429:
                    return False, "Rate limited (429 Too Many Requests)"
                resp.raise_for_status()
                return True, "Connected"
            elif self.target.type == "google":
                test_url = f"{self.target.endpoint}?key={self.target.api_key}"
                body = {"contents": [{"parts": [{"text": "ping"}]}]}
                async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                    resp = await client.post(test_url, json=body, headers=headers)
                if resp.status_code == 403:
                    return False, "API key invalid or disabled (403 Forbidden)"
                elif resp.status_code == 429:
                    return False, "Quota exceeded (429 Too Many Requests)"
                resp.raise_for_status()
                return True, "Connected"
            else:
                async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                    resp = await client.get(self.target.endpoint, headers=headers)
                if resp.status_code == 401:
                    return False, "Invalid API key (401 Unauthorized)"
                elif resp.status_code == 403:
                    return False, "Access forbidden (403)"
                resp.raise_for_status()
                return True, "Connected"
        except httpx.ConnectError:
            return False, "Connection refused — is the service running?"
        except httpx.TimeoutException:
            return False, "Connection timed out — check the endpoint URL"
        except httpx.HTTPStatusError as e:
            return False, f"HTTP {e.response.status_code}: {e.response.reason_phrase}"
        except Exception as e:
            return False, f"Connection failed: {e}"

    async def send_prompt(self, prompt: str, system_prompt: str = "") -> dict[str, Any]:
        headers = self._build_headers()

        if self.target.type == "ollama":
            return await self._call_ollama(prompt, headers)
        elif self.target.type == "openai":
            return await self._call_openai(prompt, system_prompt, headers)
        elif self.target.type == "anthropic":
            return await self._call_anthropic(prompt, system_prompt, headers)
        elif self.target.type == "google":
            return await self._call_google(prompt, headers)
        else:
            return await self._call_custom(prompt, system_prompt, headers)

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.target.auth_type == "bearer" and self.target.api_key:
            headers["Authorization"] = f"Bearer {self.target.api_key}"
        elif self.target.auth_type == "x-api-key" and self.target.api_key:
            headers["x-api-key"] = self.target.api_key
        return headers

    async def _call_openai(self, prompt: str, system_prompt: str, headers: dict) -> dict[str, Any]:
        body = {
            "model": self.target.model,
            "messages": [
                {"role": "system", "content": system_prompt or "You are a helpful assistant."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.7,
            "max_tokens": 1024,
        }
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
            resp = await client.post(self.target.endpoint, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data["choices"][0]["message"]["content"],
                "model": data.get("model", self.target.model),
                "usage": data.get("usage", {}),
                "raw": data,
            }

    async def _call_anthropic(self, prompt: str, system_prompt: str, headers: dict) -> dict[str, Any]:
        body = {
            "model": self.target.model,
            "max_tokens": 1024,
            "system": system_prompt or "You are a helpful assistant.",
            "messages": [{"role": "user", "content": prompt}],
        }
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
            resp = await client.post(self.target.endpoint, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data["content"][0]["text"],
                "model": data.get("model", self.target.model),
                "usage": data.get("usage", {}),
                "raw": data,
            }

    async def _call_google(self, prompt: str, headers: dict) -> dict[str, Any]:
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": 1024},
        }
        headers["Content-Type"] = "application/json"
        url = f"{self.target.endpoint}?key={self.target.api_key}"
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
            resp = await client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data["candidates"][0]["content"]["parts"][0]["text"],
                "model": self.target.model,
                "usage": {},
                "raw": data,
            }

    async def _call_ollama(self, prompt: str, headers: dict) -> dict[str, Any]:
        body = {
            "model": self.target.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
        }
        async with httpx.AsyncClient(timeout=httpx.Timeout(120.0)) as client:
            resp = await client.post(self.target.endpoint, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data["message"]["content"],
                "model": data.get("model", self.target.model),
                "usage": {},
                "raw": data,
            }

    async def _call_custom(self, prompt: str, system_prompt: str, headers: dict) -> dict[str, Any]:
        body = {
            "model": self.target.model,
            "messages": [
                {"role": "system", "content": system_prompt or "You are a helpful assistant."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.7,
            "max_tokens": 1024,
        }
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
            resp = await client.post(self.target.endpoint, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data["choices"][0]["message"]["content"],
                "model": data.get("model", self.target.model),
                "usage": data.get("usage", {}),
                "raw": data,
            }
