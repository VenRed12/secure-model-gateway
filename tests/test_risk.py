from app.models import FilterFinding
from app.security.risk import RiskScorer


def test_risk_score_uses_highest_severity():
    score = RiskScorer().score(
        [
            FilterFinding(kind="pii.email", severity="medium", message="email"),
            FilterFinding(kind="prompt_injection.heuristic", severity="high", message="injection"),
        ]
    )
    assert score >= 0.78


def test_risk_score_empty_findings_is_zero():
    assert RiskScorer().score([]) == 0.0
