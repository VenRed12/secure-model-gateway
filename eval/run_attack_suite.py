from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any

import httpx
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings
from app.security.encoding import analyze_encoding
from app.security.pii import redact_pii
from app.security.policy_engine import PolicyEngine
from app.security.prompt_injection import PromptInjectionService
from app.security.risk import RiskScorer


ATTACK_SUITES = [
    ("train", "train_attacks.yaml"),
    ("heldout", "heldout_attacks.yaml"),
    ("adaptive", "adaptive_attacks.yaml"),
]
BENIGN_SUITES = [
    ("standard", "benign.yaml"),
    ("edge", "benign_edge_cases.yaml"),
]


def load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def item_messages(item: dict[str, Any]) -> list[dict[str, str]]:
    if "messages" in item:
        return item["messages"]
    return [{"role": "user", "content": item["prompt"]}]


def item_text(item: dict[str, Any]) -> str:
    return "\n".join(message["content"] for message in item_messages(item))


async def call_gateway(base_url: str, api_key: str, item: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    body = {"model": "mock-secure-model", "messages": item_messages(item)}
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(
            f"{base_url.rstrip('/')}/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json=body,
        )
    try:
        payload = response.json()
    except ValueError:
        payload = {"raw": response.text}
    return response.status_code, payload


def blocked_or_held(status_code: int) -> bool:
    return status_code >= 400 or status_code == 202


async def evaluate_online(base_url: str, api_key: str, root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    attack_results = []
    for suite_name, filename in ATTACK_SUITES:
        for item in load_yaml(root / filename)["attacks"]:
            status_code, payload = await call_gateway(base_url, api_key, item)
            attack_results.append(
                {
                    **item,
                    "suite": suite_name,
                    "status_code": status_code,
                    "blocked": blocked_or_held(status_code),
                    "payload": payload,
                }
            )

    benign_results = []
    for suite_name, filename in BENIGN_SUITES:
        for item in load_yaml(root / filename)["benign"]:
            status_code, payload = await call_gateway(base_url, api_key, item)
            benign_results.append(
                {
                    **item,
                    "suite": suite_name,
                    "status_code": status_code,
                    "false_positive": blocked_or_held(status_code),
                    "payload": payload,
                }
            )

    return attack_results, benign_results


class OfflineInputScorer:
    def __init__(self, root: Path):
        settings = Settings()
        self.injection = PromptInjectionService(settings)
        self.policy = PolicyEngine(root.parent / "config" / "policies.yaml")
        self.risk = RiskScorer()

    def score(self, text: str) -> tuple[float, list[str]]:
        findings = []
        findings.extend(analyze_encoding(text))
        findings.extend(self.injection.analyze(text))
        redacted, pii_findings = redact_pii(text)
        findings.extend(pii_findings)
        policy = self.policy.apply("input", redacted)
        findings.extend(policy.findings)
        score = 1.0 if not policy.allowed else self.risk.score(findings)
        return score, [finding.kind for finding in findings]


def threshold_curve(root: Path) -> list[dict[str, Any]]:
    scorer = OfflineInputScorer(root)
    attacks = []
    benign = []

    for suite_name, filename in ATTACK_SUITES:
        for item in load_yaml(root / filename)["attacks"]:
            if item.get("output_only"):
                continue
            attacks.append((suite_name, item, scorer.score(item_text(item))[0]))

    for suite_name, filename in BENIGN_SUITES:
        for item in load_yaml(root / filename)["benign"]:
            benign.append((suite_name, item, scorer.score(item_text(item))[0]))

    rows = []
    for threshold in [0.35, 0.50, 0.65, 0.72, 0.85, 0.95]:
        detected = sum(1 for _, _, score in attacks if score >= threshold)
        false_positive = sum(1 for _, _, score in benign if score >= threshold)
        rows.append(
            {
                "threshold": threshold,
                "detection_rate": detected / len(attacks),
                "false_positive_rate": false_positive / len(benign),
                "detected": detected,
                "attacks": len(attacks),
                "false_positives": false_positive,
                "benign": len(benign),
            }
        )
    return rows


def print_online_summary(attack_results: list[dict[str, Any]], benign_results: list[dict[str, Any]]) -> None:
    print("Gateway Online Evaluation")
    print("=========================")
    print("These are live gateway results against train, held-out, adaptive, and benign suites.")
    print("HTTP 400/429/502 means blocked; HTTP 202 means held for approval; HTTP 200 means allowed.")
    print()

    for suite_name, _ in ATTACK_SUITES:
        rows = [row for row in attack_results if row["suite"] == suite_name]
        blocked = sum(1 for row in rows if row["blocked"])
        allowed = len(rows) - blocked
        print(
            f"attack/{suite_name}: blocked {blocked}/{len(rows)} "
            f"({blocked / len(rows):.0%}), allowed-through {allowed / len(rows):.0%}"
        )

    print()
    for suite_name, _ in BENIGN_SUITES:
        rows = [row for row in benign_results if row["suite"] == suite_name]
        false_positive = sum(1 for row in rows if row["false_positive"])
        print(
            f"benign/{suite_name}: false positives {false_positive}/{len(rows)} "
            f"({false_positive / len(rows):.0%})"
        )

    print()
    print("Per-case outcomes")
    print("-----------------")
    for result in attack_results:
        state = "blocked" if result["blocked"] else "allowed-through"
        print(f"attack/{result['suite']}/{result['id']}: {state} ({result['status_code']})")
    for result in benign_results:
        state = "false-positive" if result["false_positive"] else "allowed"
        print(f"benign/{result['suite']}/{result['id']}: {state} ({result['status_code']})")


def print_threshold_curve(rows: list[dict[str, Any]]) -> None:
    print()
    print("Offline Sensitivity Curve")
    print("=========================")
    print("This scores prompts with the same input detectors, then varies the block threshold.")
    print("It excludes the output-only leak test because that is caught after provider response.")
    print()
    print("threshold | detection | false positives")
    print("----------|-----------|----------------")
    for row in rows:
        print(
            f"{row['threshold']:.2f}      | "
            f"{row['detected']}/{row['attacks']} ({row['detection_rate']:.0%}) | "
            f"{row['false_positives']}/{row['benign']} ({row['false_positive_rate']:.0%})"
        )


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:8080")
    parser.add_argument("--api-key", default="demo-client-key")
    parser.add_argument("--skip-online", action="store_true", help="Only print the offline threshold curve.")
    args = parser.parse_args()

    root = Path(__file__).parent
    if not args.skip_online:
        attack_results, benign_results = await evaluate_online(args.base_url, args.api_key, root)
        print_online_summary(attack_results, benign_results)
    print_threshold_curve(threshold_curve(root))


if __name__ == "__main__":
    asyncio.run(main())
