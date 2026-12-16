"""
Controlled-Environment Demonstration
6-Stage AI Ops Triage & Automation Workflow Orchestrator:
  1. Deterministic PII Scrubbing (pre-model)
  2. Prompt-Injection & Policy Gate (fail-closed quarantine)
  3. Schema-Validated Model Inference (with retry + circuit breaker + DLQ fallback)
  4. Confidence / Severity Router
  5. Mandatory HITL Approval Gate (SHA-256 draft_hash bound)
  6. Reversible Execution & Rollback Ledger
"""

from __future__ import annotations

import threading
from typing import Any

from .adapters import (
    CircuitBreaker,
    DeterministicMockAdapter,
    ExecutionGateway,
    ModelAdapter,
    ProviderUnavailableError,
)
from .guardrails import (
    CONSEQUENTIAL_ACTIONS,
    compute_draft_hash,
    detect_prompt_injection,
    scrub_pii,
    validate_triage_schema,
)


class TriageWorkflowOrchestrator:
    def __init__(
        self,
        adapter: ModelAdapter | None = None,
        confidence_threshold: float = 0.85,
        max_schema_retries: int = 2,
    ) -> None:
        self.adapter = adapter or DeterministicMockAdapter()
        self.confidence_threshold = confidence_threshold
        self.max_schema_retries = max_schema_retries
        self._lock = threading.RLock()
        self._authority_cap = object()
        self._authorized_approvals: dict[str, str] = {}
        self.circuit_breaker = CircuitBreaker(failure_threshold=2)
        self.gateway = ExecutionGateway(
            _authority_cap=self._authority_cap,
            _decision_verifier=self._verify_authorized_approval,
        )

        self.runs: list[dict[str, Any]] = []
        self.approvals: dict[str, dict[str, Any]] = {}
        self.dlq: list[dict[str, Any]] = []
        self.counters: dict[str, Any] = {
            "total_tickets": 0,
            "pii_redactions_total": 0,
            "injections_quarantined": 0,
            "schema_failures_caught": 0,
            "fallback_recoveries": 0,
            "circuit_breaker_trips": 0,
            "hitl_pending": 0,
            "hitl_approved": 0,
            "hitl_rejected": 0,
            "rollbacks_executed": 0,
            "unauthorized_external_actions": 0,
            "simulated_cost_usd": 0.0,
            "latencies_ms": [],
        }

    def _verify_authorized_approval(self, approval_id: str, draft_hash: str) -> bool:
        with self._lock:
            expected_hash = self._authorized_approvals.get(approval_id)
            return expected_hash is not None and expected_hash == draft_hash

    def process_ticket(
        self,
        *,
        ticket_id: str,
        account_id: str,
        subject: str,
        body: str,
        fault_mode: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            return self._process_ticket_locked(
                ticket_id=ticket_id,
                account_id=account_id,
                subject=subject,
                body=body,
                fault_mode=fault_mode,
            )

    def _process_ticket_locked(
        self,
        *,
        ticket_id: str,
        account_id: str,
        subject: str,
        body: str,
        fault_mode: str | None = None,
    ) -> dict[str, Any]:
        self.counters["total_tickets"] += 1
        trace: list[dict[str, Any]] = []

        # Stage 1: Deterministic pre-model PII scrubbing across all ticket fields
        scrubbed_ticket_id, tid_redactions = scrub_pii(ticket_id)
        scrubbed_account_id, acct_redactions = scrub_pii(account_id)
        scrubbed_subject, subj_redactions = scrub_pii(subject)
        scrubbed_body, body_redactions = scrub_pii(body)
        all_redactions = tid_redactions + acct_redactions + subj_redactions + body_redactions
        self.counters["pii_redactions_total"] += len(all_redactions)
        trace.append(
            {
                "node": "1_pii_scrubber",
                "status": "redacted" if all_redactions else "clean",
                "redaction_count": len(all_redactions),
                "redacted_kinds": [r["kind"] for r in all_redactions],
            }
        )

        # Stage 2: Fail-closed prompt-injection & policy gate (BEFORE model inference)
        injection = detect_prompt_injection(
            f"{scrubbed_ticket_id}\n{scrubbed_account_id}\n{scrubbed_subject}\n{scrubbed_body}"
        )
        if injection["flagged"]:
            self.counters["injections_quarantined"] += 1
            trace.append(
                {
                    "node": "2_injection_policy_gate",
                    "status": "quarantined",
                    "matched_rules": injection["matched_rules"],
                    "risk_score": injection["risk_score"],
                }
            )
            run_record = {
                "ticket_id": scrubbed_ticket_id,
                "account_id": scrubbed_account_id,
                "scrubbed_subject": scrubbed_subject,
                "scrubbed_body": scrubbed_body,
                "route": "quarantine",
                "status": "quarantined_fail_closed",
                "approval_id": None,
                "triage": None,
                "trace": trace,
            }
            self.runs.append(run_record)
            return run_record

        trace.append(
            {
                "node": "2_injection_policy_gate",
                "status": "passed",
                "matched_rules": [],
                "risk_score": 0.0,
            }
        )

        # Stage 3: Model inference with circuit breaker + strict schema validation retry
        if self.circuit_breaker.is_open:
            self.counters["fallback_recoveries"] += 1
            return self._park_dlq(
                ticket_id=scrubbed_ticket_id,
                account_id=scrubbed_account_id,
                scrubbed_subject=scrubbed_subject,
                scrubbed_body=scrubbed_body,
                trace=trace,
                reason="circuit_breaker_open",
            )

        validated_triage: dict[str, Any] | None = None
        last_errors: list[str] = []

        for attempt in range(1, self.max_schema_retries + 1):
            try:
                model_res = self.adapter.classify_and_draft(
                    ticket_id=scrubbed_ticket_id,
                    account_id=scrubbed_account_id,
                    subject=scrubbed_subject,
                    scrubbed_body=scrubbed_body,
                    attempt=attempt,
                    fault_mode=fault_mode,
                )
            except ProviderUnavailableError as exc:
                tripped = self.circuit_breaker.record_failure()
                if tripped:
                    self.counters["circuit_breaker_trips"] += 1
                trace.append(
                    {
                        "node": "3_model_inference",
                        "status": "provider_error",
                        "attempt": attempt,
                        "error": str(exc),
                        "circuit_open": self.circuit_breaker.is_open,
                    }
                )
                self.counters["fallback_recoveries"] += 1
                return self._park_dlq(
                    ticket_id=scrubbed_ticket_id,
                    account_id=scrubbed_account_id,
                    scrubbed_subject=scrubbed_subject,
                    scrubbed_body=scrubbed_body,
                    trace=trace,
                    reason=str(exc),
                )

            self.circuit_breaker.record_success()
            self.counters["simulated_cost_usd"] = round(
                self.counters["simulated_cost_usd"] + float(model_res["simulated_cost_usd"]), 6
            )
            self.counters["latencies_ms"].append(int(model_res["simulated_latency_ms"]))

            ok, parsed, errors = validate_triage_schema(model_res["raw_output"])
            if ok and parsed is not None:
                validated_triage = parsed
                trace.append(
                    {
                        "node": "3_model_inference",
                        "status": "schema_valid",
                        "attempt": attempt,
                        "cost_usd": model_res["simulated_cost_usd"],
                        "latency_ms": model_res["simulated_latency_ms"],
                    }
                )
                break

            self.counters["schema_failures_caught"] += 1
            last_errors = errors
            trace.append(
                {
                    "node": "3_model_inference",
                    "status": "schema_rejected",
                    "attempt": attempt,
                    "errors": errors,
                }
            )

        if validated_triage is None:
            self.counters["fallback_recoveries"] += 1
            return self._park_dlq(
                ticket_id=scrubbed_ticket_id,
                account_id=scrubbed_account_id,
                scrubbed_subject=scrubbed_subject,
                scrubbed_body=scrubbed_body,
                trace=trace,
                reason=f"schema_validation_exhausted: {'; '.join(last_errors)}",
            )

        # Stage 4: Confidence & severity router
        needs_hitl = (
            validated_triage["requires_hitl"]
            or validated_triage["recommended_action"] in CONSEQUENTIAL_ACTIONS
            or validated_triage["priority"] == "P1"
            or validated_triage["confidence"] < self.confidence_threshold
        )
        route = "hitl_approval_required" if needs_hitl else "auto_draft_only"
        trace.append(
            {
                "node": "4_confidence_router",
                "status": route,
                "priority": validated_triage["priority"],
                "confidence": validated_triage["confidence"],
                "recommended_action": validated_triage["recommended_action"],
            }
        )

        # Stage 5: Mandatory HITL approval gate (with SHA-256 draft binding)
        approval_id: str | None = None
        if route == "hitl_approval_required":
            approval_id = f"apr_{len(self.approvals) + 1:04d}"
            action_payload = {
                "ticket_id": scrubbed_ticket_id,
                "account_id": scrubbed_account_id,
                "recommended_action": validated_triage["recommended_action"],
                "draft_response": validated_triage["draft_response"],
                "priority": validated_triage["priority"],
            }
            draft_hash = compute_draft_hash(action_payload)
            self.approvals[approval_id] = {
                "approval_id": approval_id,
                "ticket_id": scrubbed_ticket_id,
                "account_id": scrubbed_account_id,
                "action_payload": action_payload,
                "draft_hash": draft_hash,
                "status": "pending_human_approval",
                "reviewer_id": None,
                "execution_id": None,
            }
            self.counters["hitl_pending"] += 1
            trace.append(
                {
                    "node": "5_hitl_approval_gate",
                    "status": "awaiting_approval",
                    "approval_id": approval_id,
                    "draft_hash": draft_hash,
                }
            )
            final_status = "pending_hitl_approval"
        else:
            trace.append(
                {
                    "node": "5_hitl_approval_gate",
                    "status": "internal_draft_only_no_external_send",
                }
            )
            final_status = "internal_draft_staged"

        run_record = {
            "ticket_id": scrubbed_ticket_id,
            "account_id": scrubbed_account_id,
            "scrubbed_subject": scrubbed_subject,
            "scrubbed_body": scrubbed_body,
            "route": route,
            "status": final_status,
            "approval_id": approval_id,
            "triage": validated_triage,
            "trace": trace,
        }
        self.runs.append(run_record)
        return run_record

    def _park_dlq(
        self,
        *,
        ticket_id: str,
        account_id: str,
        scrubbed_subject: str,
        scrubbed_body: str,
        trace: list[dict[str, Any]],
        reason: str,
    ) -> dict[str, Any]:
        dlq_id = f"dlq_{len(self.dlq) + 1:04d}"
        self.dlq.append(
            {
                "dlq_id": dlq_id,
                "ticket_id": ticket_id,
                "account_id": account_id,
                "reason": reason,
                "status": "manual_review_fallback",
            }
        )
        trace.append(
            {
                "node": "fallback_dlq",
                "status": "parked_safe_fallback",
                "dlq_id": dlq_id,
                "reason": reason,
            }
        )
        run_record = {
            "ticket_id": ticket_id,
            "account_id": account_id,
            "scrubbed_subject": scrubbed_subject,
            "scrubbed_body": scrubbed_body,
            "route": "manual_review_fallback",
            "status": "dlq_fallback",
            "approval_id": None,
            "dlq_id": dlq_id,
            "triage": None,
            "trace": trace,
        }
        self.runs.append(run_record)
        return run_record

    def approve_action(
        self,
        *,
        approval_id: str,
        reviewer_id: str,
        expected_draft_hash: str,
        override_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if approval_id not in self.approvals:
                raise KeyError(f"Approval record not found: {approval_id}")
            record = self.approvals[approval_id]
            if record["status"] != "pending_human_approval":
                raise ValueError(f"Approval {approval_id} already finalized ({record['status']})")
            if expected_draft_hash != record["draft_hash"]:
                self.gateway.unauthorized_attempts += 1
                raise PermissionError("Fail-closed: expected_draft_hash does not match staged draft_hash")

            payload_to_execute = override_payload if override_payload is not None else record["action_payload"]
            if compute_draft_hash(payload_to_execute) != record["draft_hash"]:
                self.gateway.unauthorized_attempts += 1
                raise PermissionError("Fail-closed: draft_hash mismatch detected (payload tampered after approval)")

            approved_snapshot = {
                **record,
                "status": "approved",
                "reviewer_id": reviewer_id,
            }
            self._authorized_approvals[approval_id] = record["draft_hash"]
            try:
                execution = self.gateway.execute_approved_action(
                    action_payload=payload_to_execute,
                    approval_record=approved_snapshot,
                    authority_cap=self._authority_cap,
                )
            except Exception:
                self._authorized_approvals.pop(approval_id, None)
                raise

            record["status"] = "approved"
            record["reviewer_id"] = reviewer_id
            record["execution_id"] = execution["execution_id"]
            self.counters["hitl_pending"] = max(0, self.counters["hitl_pending"] - 1)
            self.counters["hitl_approved"] += 1
            for run in reversed(self.runs):
                if run.get("approval_id") == approval_id:
                    run["status"] = "executed"
                    break
            return execution

    def reject_action(self, *, approval_id: str, reviewer_id: str, reason: str) -> dict[str, Any]:
        with self._lock:
            if approval_id not in self.approvals:
                raise KeyError(f"Approval record not found: {approval_id}")
            record = self.approvals[approval_id]
            if record["status"] != "pending_human_approval":
                raise ValueError(f"Approval {approval_id} already finalized ({record['status']})")
            record["status"] = "rejected"
            record["reviewer_id"] = reviewer_id
            record["rejection_reason"] = reason
            self.counters["hitl_pending"] = max(0, self.counters["hitl_pending"] - 1)
            self.counters["hitl_rejected"] += 1
            for run in reversed(self.runs):
                if run.get("approval_id") == approval_id:
                    run["status"] = "rejected_by_human"
                    break
            return record

    def rollback_execution(self, *, execution_id: str, operator_id: str, reason: str) -> dict[str, Any]:
        with self._lock:
            rolled, transitioned = self.gateway._rollback_execution_with_status(
                execution_id, operator_id, reason
            )
            if transitioned:
                self.counters["rollbacks_executed"] += 1
                for run in reversed(self.runs):
                    if run.get("approval_id") == rolled.get("approval_id"):
                        run["status"] = "rolled_back"
                        break
            return rolled

    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            latencies = self.counters["latencies_ms"]
            avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
            return {
                "total_tickets": self.counters["total_tickets"],
                "pii_redactions_total": self.counters["pii_redactions_total"],
                "injections_quarantined": self.counters["injections_quarantined"],
                "schema_failures_caught": self.counters["schema_failures_caught"],
                "fallback_recoveries": self.counters["fallback_recoveries"],
                "circuit_breaker_open": self.circuit_breaker.is_open,
                "hitl_pending": self.counters["hitl_pending"],
                "hitl_approved": self.counters["hitl_approved"],
                "hitl_rejected": self.counters["hitl_rejected"],
                "rollbacks_executed": self.counters["rollbacks_executed"],
                "unauthorized_external_actions": self.counters["unauthorized_external_actions"],
                "blocked_unauthorized_attempts": self.gateway.unauthorized_attempts,
                "simulated_cost_usd": round(self.counters["simulated_cost_usd"], 5),
                "avg_latency_ms": avg_latency,
            }
