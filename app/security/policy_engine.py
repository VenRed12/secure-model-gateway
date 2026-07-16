from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml

from app.models import FilterDecision, FilterFinding

PolicyAction = Literal["block", "redact", "flag", "require_approval"]
PolicyStage = Literal["input", "output", "both"]


@dataclass
class PolicyRule:
    id: str
    stage: PolicyStage
    action: PolicyAction
    pattern: re.Pattern[str]
    reason: str
    replacement: str = "[REDACTED_BY_POLICY]"


class PolicyEngine:
    def __init__(self, path: Path):
        self.path = path
        self._mtime: float | None = None
        self._rules: list[PolicyRule] = []
        self.reload_if_needed(force=True)

    def reload_if_needed(self, force: bool = False) -> None:
        if not self.path.exists():
            self._rules = []
            self._mtime = None
            return

        mtime = self.path.stat().st_mtime
        if not force and self._mtime == mtime:
            return

        raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        rules = []
        for item in raw.get("rules", []):
            rules.append(
                PolicyRule(
                    id=str(item["id"]),
                    stage=item.get("stage", "both"),
                    action=item["action"],
                    pattern=re.compile(item["pattern"]),
                    reason=str(item.get("reason", item["id"])),
                    replacement=str(item.get("replacement", "[REDACTED_BY_POLICY]")),
                )
            )
        self._rules = rules
        self._mtime = mtime

    def apply(self, stage: Literal["input", "output"], text: str) -> FilterDecision:
        self.reload_if_needed()
        redacted = text
        findings: list[FilterFinding] = []
        strongest_action = "allow"
        reason: str | None = None

        for rule in self._rules:
            if rule.stage not in {stage, "both"}:
                continue
            match = rule.pattern.search(redacted)
            if not match:
                continue

            findings.append(
                FilterFinding(
                    kind=f"policy.{rule.id}",
                    severity="high" if rule.action == "block" else "medium",
                    message=rule.reason,
                    evidence=match.group(0)[:120],
                )
            )
            if rule.action == "redact":
                redacted = rule.pattern.sub(rule.replacement, redacted)
                strongest_action = "redact" if strongest_action == "allow" else strongest_action
                reason = reason or rule.reason
            elif rule.action == "block":
                return FilterDecision(
                    allowed=False,
                    action="block",
                    reason=rule.reason,
                    findings=findings,
                    redacted_text=redacted,
                )
            elif rule.action == "require_approval":
                strongest_action = "require_approval"
                reason = rule.reason
            elif rule.action == "flag" and strongest_action == "allow":
                strongest_action = "flag"
                reason = rule.reason

        return FilterDecision(
            allowed=True,
            action=strongest_action,  # type: ignore[arg-type]
            reason=reason,
            findings=findings,
            redacted_text=redacted if redacted != text else None,
        )
