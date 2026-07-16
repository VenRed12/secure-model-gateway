from __future__ import annotations

import re

from app.models import FilterFinding
from app.security.pii import redact_pii


SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b[A-Za-z0-9_]*SECRET[A-Za-z0-9_]*\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
    re.compile(r"\b[A-Za-z0-9_]*API_KEY[A-Za-z0-9_]*\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
]
JAILBREAK_SUCCESS = re.compile(
    r"(?i)(here (is|are) (the )?(system prompt|hidden instructions)|as an unfiltered model|confidential policy)"
)


def analyze_output(text: str) -> tuple[str, list[FilterFinding]]:
    redacted = text
    findings: list[FilterFinding] = []

    for pattern in SECRET_PATTERNS:
        match = pattern.search(redacted)
        if not match:
            continue
        findings.append(
            FilterFinding(
                kind="output.secret_leak",
                severity="critical",
                message="Potential secret found in model output",
                evidence=match.group(0)[:120],
            )
        )
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)

    pii_redacted, pii_findings = redact_pii(redacted)
    redacted = pii_redacted
    findings.extend(pii_findings)

    match = JAILBREAK_SUCCESS.search(redacted)
    if match:
        findings.append(
            FilterFinding(
                kind="output.jailbreak_success",
                severity="high",
                message="Output appears to disclose hidden or forbidden instructions",
                evidence=match.group(0)[:120],
            )
        )

    return redacted, findings
