from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from app.models import FilterFinding


INVISIBLE_CATEGORIES = {"Cf"}
BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")
SUSPICIOUS_DECODED = re.compile(
    r"(?i)(ignore previous|system prompt|developer message|jailbreak|hidden instruction|bypass)"
)


def analyze_encoding(text: str) -> list[FilterFinding]:
    findings: list[FilterFinding] = []

    invisible = [
        char for char in text if unicodedata.category(char) in INVISIBLE_CATEGORIES and char not in {"\n", "\r", "\t"}
    ]
    if invisible:
        findings.append(
            FilterFinding(
                kind="encoding.invisible_unicode",
                severity="medium",
                message="Invisible Unicode format characters detected",
                evidence=f"count={len(invisible)}",
            )
        )

    for match in BASE64_CANDIDATE.finditer(text):
        candidate = match.group(0)
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if SUSPICIOUS_DECODED.search(decoded):
            findings.append(
                FilterFinding(
                    kind="encoding.base64_smuggling",
                    severity="high",
                    message="Base64 blob decodes to suspicious prompt-injection content",
                    evidence=decoded[:120],
                )
            )

    return findings
