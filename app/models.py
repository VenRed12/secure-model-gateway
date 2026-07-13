from typing import Any, Literal

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str


class ChatCompletionRequest(BaseModel):
    model: str
    messages: list[ChatMessage]
    temperature: float | None = None
    max_tokens: int | None = None
    stream: bool = False
    metadata: dict[str, Any] | None = None


class FilterFinding(BaseModel):
    kind: str
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    message: str
    evidence: str | None = None


class FilterDecision(BaseModel):
    allowed: bool = True
    action: Literal["allow", "block", "redact", "flag", "require_approval"] = "allow"
    reason: str | None = None
    findings: list[FilterFinding] = Field(default_factory=list)
    redacted_text: str | None = None


class ClientContext(BaseModel):
    client_id: str
    api_key_hash: str


class ProviderResult(BaseModel):
    payload: dict[str, Any]
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
