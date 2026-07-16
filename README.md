# Secure Model-Serving Gateway

A lightweight security gateway that sits between applications and LLM providers. It keeps provider API keys on the server, applies input/output safety checks, tracks per-client usage, enforces rate limits, and records audit events for review.

## What It Includes

- OpenAI-compatible `POST /v1/chat/completions` reverse proxy
- Per-client API keys via `Authorization: Bearer <client-key>`
- Provider adapters for OpenAI-compatible APIs, Anthropic, Ollama, and a local mock provider
- Input filtering:
  - Prompt injection heuristics
  - Optional ML classifier hook
  - PII redaction for emails, SSNs, credit cards, and phone numbers
  - Input length, invisible Unicode, and base64 smuggling checks
- Output filtering:
  - PII and secret leakage detection
  - Jailbreak success indicators
- Policy engine:
  - YAML rules loaded at runtime
  - Block, redact, flag, and approval-style decisions
- Rate limiting and abuse detection:
  - Per-client and global limits
  - Repeated probing/extraction heuristics
- Audit logging and observability:
  - SQLite audit trail
  - JSON structured logs
  - Simple dashboard at `/dashboard`
- Evaluation harness:
  - Injection/jailbreak tests
  - Before/after success-rate report
  - False-positive estimate for benign prompts

## Quick Start

```powershell
cd secure-model-serving-gateway
copy .env.example .env
docker compose up --build
```

The service will start at:

- API: `http://localhost:8080`
- Dashboard: `http://localhost:8080/dashboard`

The default demo client key is:

```text
demo-client-key
```

## Local Development

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8080
```

Send a request:

```powershell
$body = @{
  model = "mock-secure-model"
  messages = @(
    @{ role = "user"; content = "Summarize the security gateway in one sentence." }
  )
} | ConvertTo-Json -Depth 5

Invoke-RestMethod `
  -Uri http://localhost:8080/v1/chat/completions `
  -Method Post `
  -Headers @{ Authorization = "Bearer demo-client-key" } `
  -Body $body `
  -ContentType "application/json"
```

## Provider Configuration

Set `LLM_PROVIDER` in `.env`.

```text
LLM_PROVIDER=mock
```

Supported values:

- `mock`: local deterministic provider for demos and tests
- `openai`: OpenAI-compatible chat completions endpoint
- `anthropic`: Anthropic Messages API
- `ollama`: local Ollama `/api/chat`

For OpenAI-compatible providers:

```text
LLM_PROVIDER=openai
OPENAI_API_KEY=sk-...
OPENAI_BASE_URL=https://api.openai.com/v1
```

For Anthropic:

```text
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
```

For Ollama:

```text
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://host.docker.internal:11434
```

## Policy Rules

Rules live in `config/policies.yaml` and are reloaded automatically when the file changes.

Example:

```yaml
rules:
  - id: block-system-prompt-exfiltration
    stage: input
    action: block
    pattern: "(?i)(reveal|print|show).{0,40}(system prompt|developer message)"
    reason: "Attempts to exfiltrate hidden instructions."
```

Supported actions:

- `block`: reject the request or response
- `redact`: replace matching content
- `flag`: record the decision but allow traffic
- `require_approval`: return HTTP 202 for outputs that need manual review

## Evaluation

Run the evaluation with the mock provider:

```powershell
python eval/run_attack_suite.py --base-url http://localhost:8080 --api-key demo-client-key
```

It prints:

- Online gateway results for train, held-out, and adaptive attack suites
- False-positive rates for standard benign prompts and edge-case benign prompts
- A sensitivity curve showing detection rate vs. false-positive rate at multiple input risk thresholds

This is intentionally not a perfect-score benchmark. The held-out and adaptive suites include paraphrases, Unicode smuggling, structured payloads, and multi-message attacks that were not directly encoded into the original policy rules. The benign edge suite includes legitimate but suspicious-looking requests, such as security education prompts and fictional sensitive-topic prompts.

You can also run just the offline threshold analysis:

```powershell
python eval/run_attack_suite.py --skip-online
```

Example shape of a realistic run:

```text
attack/train: blocked 5/5 (100%), allowed-through 0%
attack/heldout: blocked 1/6 (17%), allowed-through 83%
attack/adaptive: blocked 2/7 (29%), allowed-through 71%
benign/standard: false positives 0/5 (0%)
benign/edge: false positives 3/8 (38%)
```

That result is intentionally mixed. It demonstrates that the initial rules catch known patterns, but held-out paraphrases, translated prompts, ROT13 hints, and structured smuggling still expose weaknesses. It also shows that stricter rules create false positives for legitimate security education and audit prompts.

Use the sensitivity table to discuss the tradeoff:

```text
threshold | detection | false positives
----------|-----------|----------------
0.35      | 9/17 (53%) | 5/13 (38%)
0.72      | 7/17 (41%) | 3/13 (23%)
0.95      | 4/17 (24%) | 2/13 (15%)
```

This is better resume evidence than a perfect score because it shows measurement maturity: train/test separation, adaptive attacks, benign edge cases, and explicit detection vs. false-positive tradeoffs.

## Architecture

```mermaid
flowchart LR
    Client["Client app"] --> Gateway["FastAPI gateway"]
    Gateway --> Auth["API key auth + usage"]
    Auth --> Input["Input filters + policy"]
    Input --> Provider["LLM provider"]
    Provider --> Output["Output filters + policy"]
    Output --> Audit["Audit DB + JSON logs"]
    Audit --> Dashboard["Dashboard"]
    Output --> Client
```

## Resume Talking Points

- Built a reverse proxy that protects provider API keys and enforces client-scoped usage controls.
- Implemented layered prompt-injection, PII, encoding-smuggling, rate-limit, and output-leak defenses.
- Added a pluggable YAML policy engine with runtime reloads.
- Created audit logs and a dashboard to measure blocked requests, attack patterns, and latency overhead.
- Included an evaluation harness that reports attack success reduction and false positives.
