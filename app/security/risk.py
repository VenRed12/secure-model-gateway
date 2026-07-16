from __future__ import annotations

from app.models import FilterFinding


SEVERITY_WEIGHTS = {
    "low": 0.2,
    "medium": 0.45,
    "high": 0.78,
    "critical": 1.0,
}

KIND_BONUSES = {
    "policy.": 0.08,
    "encoding.base64_smuggling": 0.12,
    "prompt_injection.ml": 0.12,
    "output.secret_leak": 0.15,
    "output.jailbreak_success": 0.12,
}


class RiskScorer:
    def score(self, findings: list[FilterFinding]) -> float:
        if not findings:
            return 0.0

        score = 0.0
        for finding in findings:
            weighted = SEVERITY_WEIGHTS[finding.severity]
            for prefix, bonus in KIND_BONUSES.items():
                if finding.kind.startswith(prefix):
                    weighted = min(1.0, weighted + bonus)
                    break
            score = max(score, weighted)

        if len(findings) >= 3:
            score = min(1.0, score + 0.1)
        elif len(findings) == 2:
            score = min(1.0, score + 0.05)

        return round(score, 3)
