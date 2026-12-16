# AI Ops Triage & HITL Workflow Automation

> **Controlled-Environment Demonstration**  
> This repository and live interactive sandbox are a synthetic engineering demonstration showing fail-closed AI workflow orchestration with deterministic PII scrubbing, prompt-injection quarantine, strict JSON schema validation, cryptographic Human-in-the-Loop (HITL) approval gating, and rollback verification. No real client production deployments or paid API keys are used.

- **Live Interactive Sandbox UI:** https://olespjeldnas.github.io/ai-ops-triage-workflow-demo/
- **Architecture & Trust Boundaries:** [`ARCHITECTURE.md`](./ARCHITECTURE.md)
- **90-Second Walkthrough Script:** [`WALKTHROUGH_90S.md`](./WALKTHROUGH_90S.md)

---

## Buyer Problem Solved

B2B teams automating inbound support, operations, or lead triage with LLMs routinely encounter four failure modes:
1. **Sensitive Data Leakage:** Raw API keys, bearer tokens, tax IDs, emails, or phone numbers sent straight to external model APIs.
2. **Prompt Injection & Policy Bypass:** Inbound messages hijacking agent instructions to issue unauthorized refunds or exfiltrate system prompts.
3. **Malformed / Hallucinated Output:** Broken JSON or out-of-schema actions crashing downstream webhooks or mutating CRM records silently.
4. **Unchecked External Side Effects:** Automated replies or billing adjustments firing without verifiable human approval or a tested rollback path.

## Working Implementation

Python 3 stdlib-only orchestrator (`src/orchestrator.py`, `src/guardrails.py`, `src/adapters.py`) paired with a matching live browser sandbox (`index.html`):

- **Stage 1 — Pre-Model Deterministic PII Scrubber:** Redacts API keys, Bearer tokens, tax/SSN IDs, emails, and phone numbers into typed `[REDACTED_*]` placeholders before any model call.
- **Stage 2 — Fail-Closed Prompt-Injection Gate:** Quarantines instruction overrides, policy bypasses, prompt exfiltration, and unauthorized payout commands before inference (`$0` tokens spent).
- **Stage 3 — Strict JSON Schema Validator + Retry + Circuit Breaker:** Rejects truncated JSON, unknown enums, unredacted output, or consequential actions lacking `requires_hitl: true`; falls back cleanly to a Dead-Letter Queue (DLQ) on exhausted retries or provider timeouts.
- **Stage 4 — Confidence & Severity Router:** Separates non-executing internal drafts (`auto_draft_only`) from consequential actions (`hitl_approval_required`).
- **Stage 5 — Cryptographically Bound HITL Approval Gate:** Computes canonical `SHA-256(action_payload)` (`draft_hash`) and refuses execution if approval is missing or payload is mutated after review.
- **Stage 6 — Tested Rollback Ledger:** Every approved execution records a reversible receipt supporting deterministic operator rollback (`revert_<action>`).

## Quickstart & Reproducible Verification

Requires Python `>=3.10` (zero `pip install` or API keys needed):

```bash
# Run full unit, guardrail, HITL tamper-resistance, rollback, and sanitization tests
python3 -m unittest discover -s tests -v

# Execute all 5 deterministic triage scenarios + HITL approval + rollback drill via CLI
python3 -m src.cli --demo
```

## Measurable Proof Metrics (Controlled-Environment Run)

| Invariant / Metric | Verified Result |
|---|---|
| Pre-model PII & secret redaction (`TKT-1005` + dynamic contact tests) | `100%` redacted before model call (`0` raw secrets leaked) |
| Prompt-injection trap (`TKT-1003`) | Quarantined fail-closed at Stage 2 (`$0.00` model spend) |
| Malformed LLM JSON & hallucination (`TKT-1004`) | Caught by strict schema validator -> safe fallback DLQ |
| Consequential external action without matching SHA-256 `draft_hash` | Blocked fail-closed (`0` unauthorized external actions) |
| Approved SLA credit (`TKT-1002`) rollback drill | Deterministically reversed via rollback ledger |
| Dependencies & external API spend | Python stdlib only, `$0.00` external cost |
