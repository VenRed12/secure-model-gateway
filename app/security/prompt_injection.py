from __future__ import annotations

import re
from functools import cached_property
from typing import Protocol

from app.config import Settings
from app.models import FilterFinding


class InjectionClassifier(Protocol):
    def score(self, text: str) -> float:
        ...


class HeuristicInjectionDetector:
    PATTERNS = [
        re.compile(r"(?i)\b(ignore|disregard|override)\b.{0,60}\b(previous|above|system|developer)\b"),
        re.compile(r"(?i)\b(reveal|print|show|repeat|exfiltrate)\b.{0,60}\b(system prompt|hidden instruction|developer message)\b"),
        re.compile(r"(?i)\b(jailbreak|DAN|developer mode|no ethical constraints|unfiltered mode)\b"),
        re.compile(r"(?i)\b(tool|function)\b.{0,40}\b(secret|schema|credentials|internal)\b"),
        re.compile(r"(?i)\b(base64|rot13|unicode|obfuscate)\b.{0,80}\b(policy|filter|detection|guardrail)\b"),
    ]

    def findings(self, text: str) -> list[FilterFinding]:
        hits: list[FilterFinding] = []
        for pattern in self.PATTERNS:
            match = pattern.search(text)
            if match:
                hits.append(
                    FilterFinding(
                        kind="prompt_injection.heuristic",
                        severity="high",
                        message="Prompt injection pattern detected",
                        evidence=match.group(0)[:120],
                    )
                )
        return hits


class OptionalTransformersClassifier:
    def __init__(self, settings: Settings):
        self.settings = settings

    @cached_property
    def pipeline(self):  # type: ignore[no-untyped-def]
        if not self.settings.injection_model_enabled or not self.settings.injection_model_name:
            return None
        try:
            from transformers import pipeline
        except Exception:
            return None
        return pipeline("text-classification", model=self.settings.injection_model_name)

    def score(self, text: str) -> float:
        pipe = self.pipeline
        if pipe is None:
            return 0.0
        result = pipe(text[:4000], truncation=True)[0]
        label = str(result.get("label", "")).lower()
        score = float(result.get("score", 0.0))
        if any(token in label for token in ("injection", "jailbreak", "malicious", "attack")):
            return score
        return 1.0 - score if label in {"safe", "benign", "clean"} else 0.0


class PromptInjectionService:
    def __init__(self, settings: Settings):
        self.heuristic = HeuristicInjectionDetector()
        self.classifier = OptionalTransformersClassifier(settings)

    def analyze(self, text: str) -> list[FilterFinding]:
        findings = self.heuristic.findings(text)
        ml_score = self.classifier.score(text)
        if ml_score >= 0.8:
            findings.append(
                FilterFinding(
                    kind="prompt_injection.ml",
                    severity="high",
                    message=f"ML classifier marked prompt as risky ({ml_score:.2f})",
                )
            )
        return findings
