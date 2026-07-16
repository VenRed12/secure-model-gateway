from __future__ import annotations

import re
from dataclasses import dataclass

from app.models import FilterFinding


@dataclass(frozen=True)
class PiiPattern:
    kind: str
    regex: re.Pattern[str]
    replacement: str


PII_PATTERNS = [
    PiiPattern("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    PiiPattern("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    PiiPattern("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_CARD]"),
    PiiPattern("phone", re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b"), "[REDACTED_PHONE]"),
]


def redact_pii(text: str) -> tuple[str, list[FilterFinding]]:
    findings: list[FilterFinding] = []
    redacted = text

    for pattern in PII_PATTERNS:
        matches = list(pattern.regex.finditer(redacted))
        if not matches:
            continue
        findings.append(
            FilterFinding(
                kind=f"pii.{pattern.kind}",
                severity="medium",
                message=f"Detected {pattern.kind} in text",
                evidence=matches[0].group(0)[:80],
            )
        )
        redacted = pattern.regex.sub(pattern.replacement, redacted)

    return redacted, findings
