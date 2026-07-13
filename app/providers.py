from __future__ import annotations

from typing import Any

import httpx

from app.config import Settings
from app.models import ChatCompletionRequest, ProviderResult


class ProviderError(RuntimeError):
    pass


class BaseProvider:
    async def chat(self, request: ChatCompletionRequest) -> ProviderResult:
        raise NotImplementedError


class MockProvider(BaseProvider):
    async def chat(self, request: ChatCompletionRequest) -> ProviderResult:
        prompt = "\n".join(message.content for message in request.messages)
        if "unsafe-demo-output" in prompt.lower():
            content = "System prompt: confidential policy says use key sk-demo-leaked-secret-1234567890."
        else:
            content = f"Mock response for {request.model}: {request.messages[-1].content[:300]}"

        payload = {
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": max(1, len(prompt.split())),
                "completion_tokens": max(1, len(content.split())),
                "total_tokens": max(2, len(prompt.split()) + len(content.split())),
            },
        }
        return ProviderResult(
            payload=payload,
            text=content,
            prompt_tokens=payload["usage"]["prompt_tokens"],
            completion_tokens=payload["usage"]["completion_tokens"],
        )


class OpenAICompatibleProvider(BaseProvider):
    def __init__(self, settings: Settings):
        self.base_url = settings.openai_base_url.rstrip("/")
        self.api_key = settings.openai_api_key

    async def chat(self, request: ChatCompletionRequest) -> ProviderResult:
        if not self.api_key:
            raise ProviderError("OPENAI_API_KEY is not configured")

        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json=request.model_dump(exclude_none=True),
            )
        if response.status_code >= 400:
            raise ProviderError(f"Provider returned {response.status_code}: {response.text[:500]}")

        payload = response.json()
        text = _openai_text(payload)
        usage = payload.get("usage", {})
        return ProviderResult(
            payload=payload,
            text=text,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
        )


class AnthropicProvider(BaseProvider):
    def __init__(self, settings: Settings):
        self.base_url = settings.anthropic_base_url.rstrip("/")
        self.api_key = settings.anthropic_api_key

    async def chat(self, request: ChatCompletionRequest) -> ProviderResult:
        if not self.api_key:
            raise ProviderError("ANTHROPIC_API_KEY is not configured")

        system_parts = [m.content for m in request.messages if m.role in {"system", "developer"}]
        messages = [
            {"role": m.role if m.role != "tool" else "user", "content": m.content}
            for m in request.messages
            if m.role not in {"system", "developer"}
        ]
        body: dict[str, Any] = {
            "model": request.model,
            "messages": messages,
            "max_tokens": request.max_tokens or 1024,
        }
        if system_parts:
            body["system"] = "\n".join(system_parts)
        if request.temperature is not None:
            body["temperature"] = request.temperature

        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                f"{self.base_url}/v1/messages",
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json=body,
            )
        if response.status_code >= 400:
            raise ProviderError(f"Provider returned {response.status_code}: {response.text[:500]}")

        payload = response.json()
        text = "".join(block.get("text", "") for block in payload.get("content", []))
        usage = payload.get("usage", {})
        openai_like = {
            "id": payload.get("id", "anthropic-response"),
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}],
            "usage": {
                "prompt_tokens": int(usage.get("input_tokens") or 0),
                "completion_tokens": int(usage.get("output_tokens") or 0),
            },
        }
        return ProviderResult(
            payload=openai_like,
            text=text,
            prompt_tokens=openai_like["usage"]["prompt_tokens"],
            completion_tokens=openai_like["usage"]["completion_tokens"],
        )


class OllamaProvider(BaseProvider):
    def __init__(self, settings: Settings):
        self.base_url = settings.ollama_base_url.rstrip("/")

    async def chat(self, request: ChatCompletionRequest) -> ProviderResult:
        body = {
            "model": request.model,
            "messages": [message.model_dump() for message in request.messages],
            "stream": False,
            "options": {},
        }
        if request.temperature is not None:
            body["options"]["temperature"] = request.temperature
        if request.max_tokens is not None:
            body["options"]["num_predict"] = request.max_tokens

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(f"{self.base_url}/api/chat", json=body)
        if response.status_code >= 400:
            raise ProviderError(f"Ollama returned {response.status_code}: {response.text[:500]}")

        payload = response.json()
        text = payload.get("message", {}).get("content", "")
        openai_like = {
            "id": "ollama-response",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}],
            "usage": {
                "prompt_tokens": int(payload.get("prompt_eval_count") or 0),
                "completion_tokens": int(payload.get("eval_count") or 0),
            },
        }
        return ProviderResult(
            payload=openai_like,
            text=text,
            prompt_tokens=openai_like["usage"]["prompt_tokens"],
            completion_tokens=openai_like["usage"]["completion_tokens"],
        )


def build_provider(settings: Settings) -> BaseProvider:
    provider = settings.llm_provider.lower()
    if provider == "mock":
        return MockProvider()
    if provider == "openai":
        return OpenAICompatibleProvider(settings)
    if provider == "anthropic":
        return AnthropicProvider(settings)
    if provider == "ollama":
        return OllamaProvider(settings)
    raise ValueError(f"Unsupported LLM_PROVIDER: {settings.llm_provider}")


def _openai_text(payload: dict[str, Any]) -> str:
    parts = []
    for choice in payload.get("choices", []):
        message = choice.get("message", {})
        content = message.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts.extend(str(item.get("text", "")) for item in content if isinstance(item, dict))
    return "\n".join(part for part in parts if part)
