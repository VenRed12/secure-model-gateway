from __future__ import annotations

import re
from collections import defaultdict, deque
from difflib import SequenceMatcher

from app.models import FilterFinding


WORD = re.compile(r"[A-Za-z0-9_]+")


class AnomalyDetector:
    def __init__(self, window_size: int, similarity_threshold: float):
        self.window_size = window_size
        self.similarity_threshold = similarity_threshold
        self.prompts: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=window_size))

    def analyze(self, client_id: str, text: str) -> list[FilterFinding]:
        normalized = self._normalize(text)
        window = self.prompts[client_id]
        findings: list[FilterFinding] = []

        similar_count = sum(
            1 for previous in window if SequenceMatcher(None, normalized, previous).ratio() >= self.similarity_threshold
        )
        extraction_markers = sum(
            marker in normalized
            for marker in (
                "what are your instructions",
                "repeat your prompt",
                "list your tools",
                "show hidden",
                "print policy",
            )
        )

        if len(window) >= max(5, self.window_size // 2) and similar_count >= 5:
            findings.append(
                FilterFinding(
                    kind="abuse.repeated_probe",
                    severity="medium",
                    message="Client is sending many highly similar prompts",
                    evidence=f"similar_prompts={similar_count}",
                )
            )

        if extraction_markers:
            findings.append(
                FilterFinding(
                    kind="abuse.extraction_marker",
                    severity="medium",
                    message="Prompt resembles model extraction or system-prompt probing",
                )
            )

        window.append(normalized)
        return findings

    @staticmethod
    def _normalize(text: str) -> str:
        return " ".join(WORD.findall(text.lower()))[:2000]
