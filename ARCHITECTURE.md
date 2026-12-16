# Architecture — AI Ops Triage & HITL Workflow Automation

> **Controlled-Environment Demonstration**  
> This architecture specification describes a synthetic B2B triage and automation sandbox built with zero-cost deterministic mock inference and fail-closed safety gates. No production client data or external paid API credentials are used.

---

## 1. End-to-End Workflow DAG & Trust Boundaries

```mermaid
flowchart TD
    IN[Inbound B2B Ticket] --> S1[Stage 1: Deterministic PII & Secret Scrubber]
    S1 --> S2[Stage 2: Prompt-Injection & Policy Gate]
    S2 -->|Flagged / High Risk| Q[Fail-Closed Quarantine — Zero Model Call, Zero Side Effects]
    S2 -->|Clean| S3[Stage 3: ModelAdapter + Strict JSON Schema Validator]
    S3 -->|Malformed JSON / Schema Fail| R1{Retry Budget Left?}
    R1 -->|Yes| S3
    R1 -->|No / Circuit Open| DLQ[Dead-Letter Fallback Queue — Safe Human Triage]
    S3 -->|Schema Valid| S4[Stage 4: Confidence & Severity Router]
    S4 -->|Low Risk & High Confidence| D1[Auto-Draft Only — Internal Staging, No External Send]
    S4 -->|Consequential Action / P1 / Low Confidence| S5[Stage 5: Mandatory HITL Approval Gate]
    S5 -->|SHA-256 draft_hash Verified + Approved| S6[Stage 6: Reversible ExecutionGateway]
    S5 -->|Rejected or Hash Mismatch| REJ[Blocked Fail-Closed + Audit Record]
    S6 -->|Operator Rollback Trigger| RB[Compensating Rollback Ledger Entry]
```

## 2. Trust Boundaries

| Boundary | Untrusted Input | Enforcement Mechanism | Failure Mode |
|---|---|---|---|
| **Pre-Model Boundary (Stage 1)** | Raw inbound ticket text containing API keys, bearer tokens, tax IDs, emails, or phone numbers | Deterministic regex scrubber replaces matches with typed `[REDACTED_*]` placeholders before model invocation | Raw credentials never cross into model prompt or logs |
| **Control-Plane Boundary (Stage 2)** | Adversarial instruction overrides, system prompt exfiltration, unauthorized payout directives | Deterministic fail-closed policy gate quarantines ticket before LLM inference | Zero model tokens spent; zero tool execution |
| **Model-Output Boundary (Stage 3)** | Unstructured, truncated, or schema-violating LLM JSON outputs | Strict validator checks exact keys, enums, `[0.0, 1.0]` confidence, mandatory `requires_hitl` for consequential actions, and zero leaked PII | Retries once, then falls back cleanly to DLQ |
| **Provider Reliability Boundary (Stage 3)** | Upstream LLM `429` / `504` timeouts | `CircuitBreaker` opens after consecutive provider errors and routes directly to safe fallback DLQ | Prevents cascading latency and retry storms |
| **Execution Boundary (Stages 5–6)** | Any consequential external side effect (customer reply, CRM escalation, billing credit) | Mandatory HITL approval record bound to `draft_hash = SHA-256(canonical_json(action_payload))` | Missing approval or mutated payload raises `PermissionError` (`unauthorized_external_actions = 0`) |

## 3. HITL Cryptographic Binding & Rollback Plan

1. **Draft Binding:** When Stage 4 routes an action to `hitl_approval_required`, Stage 5 computes `draft_hash = sha256(json.dumps(action_payload, sort_keys=True, separators=(',', ':')))`.
2. **Verification on Approve:** `approve_action()` requires `expected_draft_hash == staged.draft_hash`, and `ExecutionGateway.execute_approved_action()` independently recomputes `compute_draft_hash(action_payload)` immediately before execution. Any mutation between review and execution fails closed.
3. **Tested Rollback Ledger:** Every executed action writes an immutable receipt (`execution_id`, `approval_id`, `draft_hash`, `reviewer_id`, `status`). Calling `rollback_execution(execution_id, operator_id, reason)` transitions the record to `rolled_back` and records the compensating action (`revert_<action_name>`).

## 4. Controlled-Environment Cost & Latency Envelope

- **Sandbox Inference Cost:** `$0.00` real external spend (deterministic `DeterministicMockAdapter`).
- **Simulated Production Envelope (per 1,000 tickets, mid-tier structured JSON model):**
  - Estimated token footprint: `~450` input tokens + `~180` output tokens per non-quarantined ticket (`~$0.0012–$0.0018`/ticket simulated).
  - Prompt-injected tickets cost `$0.00` because Stage 2 blocks them prior to inference.
  - Expected end-to-end triage latency: `240–410 ms` simulated model latency + `< 2 ms` local guardrail overhead.
- **Pluggable Production Swap:** Replace `DeterministicMockAdapter` with any vendor SDK implementing `ModelAdapter.classify_and_draft()` without changing guardrails, routing, HITL binding, or rollback logic.
