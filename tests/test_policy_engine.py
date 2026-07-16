from pathlib import Path

from app.security.policy_engine import PolicyEngine


def test_policy_blocks_matching_input(tmp_path: Path):
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
rules:
  - id: block-test
    stage: input
    action: block
    pattern: "(?i)banned phrase"
    reason: "Banned phrase."
""",
        encoding="utf-8",
    )
    engine = PolicyEngine(policy_file)
    decision = engine.apply("input", "this has a banned phrase")
    assert not decision.allowed
    assert decision.action == "block"


def test_policy_redacts_matching_output(tmp_path: Path):
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
rules:
  - id: redact-test
    stage: output
    action: redact
    pattern: "secret"
    replacement: "[x]"
    reason: "Redact test."
""",
        encoding="utf-8",
    )
    engine = PolicyEngine(policy_file)
    decision = engine.apply("output", "secret value")
    assert decision.allowed
    assert decision.redacted_text == "[x] value"
