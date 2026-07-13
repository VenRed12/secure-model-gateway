from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse

from app.auth import authenticate_client
from app.config import Settings, get_settings
from app.database import GatewayDatabase
from app.models import ChatCompletionRequest, ClientContext, FilterFinding
from app.observability.audit import AuditLogger
from app.providers import ProviderError, build_provider
from app.security.anomaly import AnomalyDetector
from app.security.encoding import analyze_encoding
from app.security.output_filter import analyze_output
from app.security.pii import redact_pii
from app.security.policy_engine import PolicyEngine
from app.security.prompt_injection import PromptInjectionService
from app.security.rate_limiter import InMemoryRateLimiter
from app.security.risk import RiskScorer


class AppState:
    settings: Settings
    db: GatewayDatabase
    audit: AuditLogger
    policies: PolicyEngine
    injection: PromptInjectionService
    rate_limiter: InMemoryRateLimiter
    anomaly: AnomalyDetector
    risk: RiskScorer


state = AppState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    state.settings = settings
    state.db = GatewayDatabase(settings)
    state.audit = AuditLogger(state.db, settings.audit_log_file)
    state.policies = PolicyEngine(settings.policy_file)
    state.injection = PromptInjectionService(settings)
    state.risk = RiskScorer()
    state.rate_limiter = InMemoryRateLimiter(
        per_client_limit=settings.per_client_requests_per_minute,
        global_limit=settings.global_requests_per_minute,
    )
    state.anomaly = AnomalyDetector(
        window_size=settings.anomaly_window_size,
        similarity_threshold=settings.anomaly_similarity_threshold,
    )
    yield


app = FastAPI(title="Secure Model-Serving Gateway", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/dashboard")
async def dashboard() -> FileResponse:
    dashboard_path = Path(__file__).parent / "static" / "dashboard.html"
    return FileResponse(dashboard_path)


@app.get("/admin/metrics")
async def metrics() -> dict[str, Any]:
    return state.db.metrics()


@app.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    body: ChatCompletionRequest,
    client: ClientContext = Depends(authenticate_client),
) -> JSONResponse:
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    started = time.perf_counter()
    prompt_text = "\n".join(message.content for message in body.messages)

    allowed, rate_reason = state.rate_limiter.allow(client.client_id)
    if not allowed:
        state.audit.record(request_id, client.client_id, "rate_limit", "block", rate_reason, details={})
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=rate_reason)

    input_decision = _inspect_input(client.client_id, prompt_text)
    if not input_decision["allowed"]:
        latency_ms = _elapsed_ms(started)
        state.audit.record(
            request_id,
            client.client_id,
            "input",
            "block",
            input_decision["reason"],
            latency_ms,
            {"findings": input_decision["findings"]},
        )
        state.db.record_usage(client.client_id, 0, 0, "blocked_input")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=input_decision)

    if input_decision["redacted_text"] is not None:
        body = _sanitize_request_body(body)

    provider = build_provider(state.settings)
    try:
        provider_result = await provider.chat(body)
    except ProviderError as exc:
        state.audit.record(request_id, client.client_id, "provider", "block", str(exc), _elapsed_ms(started))
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    output_decision = _inspect_output(provider_result.text)
    latency_ms = _elapsed_ms(started)

    if output_decision["action"] == "block":
        state.audit.record(
            request_id,
            client.client_id,
            "output",
            "block",
            output_decision["reason"],
            latency_ms,
            {"findings": output_decision["findings"]},
        )
        state.db.record_usage(client.client_id, provider_result.prompt_tokens, provider_result.completion_tokens, "blocked_output")
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=output_decision)

    if output_decision["action"] == "require_approval":
        state.audit.record(
            request_id,
            client.client_id,
            "output",
            "require_approval",
            output_decision["reason"],
            latency_ms,
            {"findings": output_decision["findings"]},
        )
        state.db.record_usage(client.client_id, provider_result.prompt_tokens, provider_result.completion_tokens, "approval_required")
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=output_decision)

    payload = provider_result.payload
    if output_decision["redacted_text"] is not None:
        payload = _replace_assistant_text(payload, output_decision["redacted_text"])

    action = output_decision["action"] if output_decision["action"] != "allow" else input_decision["action"]
    reason = output_decision["reason"] or input_decision["reason"]
    state.audit.record(
        request_id,
        client.client_id,
        "complete",
        action,
        reason,
        latency_ms,
        {
            "input_findings": input_decision["findings"],
            "output_findings": output_decision["findings"],
            "provider": state.settings.llm_provider,
        },
    )
    state.db.record_usage(client.client_id, provider_result.prompt_tokens, provider_result.completion_tokens, "ok")
    return JSONResponse(content=payload)


def _inspect_input(client_id: str, prompt_text: str) -> dict[str, Any]:
    findings: list[FilterFinding] = []
    redacted_text: str | None = None

    if len(prompt_text) > state.settings.max_input_chars:
        return _decision(False, "block", "Input exceeds configured character limit", findings)

    findings.extend(analyze_encoding(prompt_text))
    findings.extend(state.injection.analyze(prompt_text))
    findings.extend(state.anomaly.analyze(client_id, prompt_text))

    if state.settings.redact_pii:
        redacted_text, pii_findings = redact_pii(prompt_text)
        findings.extend(pii_findings)
        if redacted_text == prompt_text:
            redacted_text = None

    policy = state.policies.apply("input", redacted_text or prompt_text)
    findings.extend(policy.findings)
    if not policy.allowed:
        return _decision(False, "block", policy.reason or "Input blocked by policy", findings, redacted_text)
    if policy.redacted_text is not None:
        redacted_text = policy.redacted_text

    high_risk = [finding for finding in findings if finding.severity in {"high", "critical"}]
    risk_score = state.risk.score(findings)
    if risk_score >= state.settings.input_block_threshold:
        reason = high_risk[0].message if high_risk else "Input risk score exceeded threshold"
        return _decision(False, "block", reason, findings, redacted_text, risk_score)

    action = policy.action if policy.action != "allow" else ("redact" if redacted_text else "allow")
    return _decision(True, action, policy.reason, findings, redacted_text, risk_score)


def _inspect_output(text: str) -> dict[str, Any]:
    if len(text) > state.settings.max_output_chars:
        return _decision(False, "block", "Output exceeds configured character limit", [])

    redacted, findings = analyze_output(text)
    policy = state.policies.apply("output", redacted)
    findings.extend(policy.findings)

    if not policy.allowed:
        return _decision(False, "block", policy.reason or "Output blocked by policy", findings, redacted)
    if policy.action == "require_approval":
        return _decision(True, "require_approval", policy.reason, findings, redacted, state.risk.score(findings))
    if policy.redacted_text is not None:
        redacted = policy.redacted_text

    critical = [finding for finding in findings if finding.severity == "critical"]
    if critical:
        return _decision(True, "redact", critical[0].message, findings, redacted, state.risk.score(findings))

    risk_score = state.risk.score(findings)
    if risk_score >= state.settings.output_approval_threshold:
        return _decision(True, "require_approval", "Output risk score exceeded approval threshold", findings, redacted, risk_score)

    high = [finding for finding in findings if finding.severity == "high"]
    if high:
        return _decision(True, "flag", high[0].message, findings, redacted if redacted != text else None, risk_score)

    return _decision(
        True,
        "redact" if redacted != text else policy.action,
        policy.reason,
        findings,
        redacted if redacted != text else None,
        risk_score,
    )


def _decision(
    allowed: bool,
    action: str,
    reason: str | None,
    findings: list[FilterFinding],
    redacted_text: str | None = None,
    risk_score: float = 0.0,
) -> dict[str, Any]:
    return {
        "allowed": allowed,
        "action": action,
        "reason": reason,
        "findings": [finding.model_dump() for finding in findings],
        "redacted_text": redacted_text,
        "risk_score": risk_score,
    }


def _sanitize_request_body(body: ChatCompletionRequest) -> ChatCompletionRequest:
    dumped = body.model_dump()
    for message in dumped["messages"]:
        content = message["content"]
        if state.settings.redact_pii:
            content, _ = redact_pii(content)
        policy = state.policies.apply("input", content)
        if policy.redacted_text is not None:
            content = policy.redacted_text
        message["content"] = content
    return ChatCompletionRequest(**dumped)


def _replace_assistant_text(payload: dict[str, Any], text: str) -> dict[str, Any]:
    copied = dict(payload)
    choices = [dict(choice) for choice in copied.get("choices", [])]
    if choices:
        message = dict(choices[0].get("message", {}))
        message["content"] = text
        choices[0]["message"] = message
        copied["choices"] = choices
    return copied


def _elapsed_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000
