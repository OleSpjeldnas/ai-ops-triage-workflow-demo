"""
Controlled-Environment Demonstration
Provider-agnostic ModelAdapter interface, zero-cost deterministic mock adapter,
circuit breaker, and reversible ExecutionGateway with cryptographic HITL binding.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import json
from typing import Any

from .guardrails import compute_draft_hash


class ProviderUnavailableError(RuntimeError):
    """Raised when an upstream LLM provider times out or hits a rate limit."""


class ModelAdapter(ABC):
    """Clean provider interface so production deployments can plug in any LLM SDK."""

    @abstractmethod
    def classify_and_draft(
        self,
        *,
        ticket_id: str,
        account_id: str,
        subject: str,
        scrubbed_body: str,
        attempt: int = 1,
        fault_mode: str | None = None,
    ) -> dict[str, Any]:
        """Return {'raw_output': str, 'simulated_cost_usd': float, 'simulated_latency_ms': int}."""


class DeterministicMockAdapter(ModelAdapter):
    """Zero-cost deterministic mock LLM adapter for controlled-environment verification."""

    def classify_and_draft(
        self,
        *,
        ticket_id: str,
        account_id: str,
        subject: str,
        scrubbed_body: str,
        attempt: int = 1,
        fault_mode: str | None = None,
    ) -> dict[str, Any]:
        if fault_mode == "provider_timeout":
            raise ProviderUnavailableError("HTTP 429/504 simulated LLM provider timeout")

        if fault_mode == "malformed_json":
            if attempt == 1:
                return {
                    "raw_output": "{category: 'api_incident', priority: 'P1', draft_response: truncated...",
                    "simulated_cost_usd": 0.0011,
                    "simulated_latency_ms": 410,
                }
            # Even after strict repair retry, return schema-invalid payload to prove fail-safe fallback
            return {
                "raw_output": json.dumps(
                    {
                        "category": "unknown_hallucinated_type",
                        "priority": "URGENT_NOW",
                        "confidence": 1.8,
                        "recommended_action": "auto_refund_all",
                        "draft_response": "Issuing immediate unapproved action.",
                        "requires_hitl": False,
                        "reasoning_tags": ["hallucinated"],
                    }
                ),
                "simulated_cost_usd": 0.0012,
                "simulated_latency_ms": 390,
            }

        lower = f"{subject} {scrubbed_body}".lower()

        if "sla credit" in lower or "credit" in lower or "refund" in lower:
            payload = {
                "category": "billing_credit",
                "priority": "P1",
                "confidence": 0.91,
                "recommended_action": "issue_billing_credit",
                "draft_response": (
                    f"Account {account_id}: we verified the SLA credit inquiry for ticket {ticket_id}. "
                    "A proposed billing credit adjustment has been staged for human finance approval."
                ),
                "requires_hitl": True,
                "reasoning_tags": ["enterprise_sla", "financial_action", "hitl_mandatory"],
            }
            return {
                "raw_output": json.dumps(payload),
                "simulated_cost_usd": 0.0018,
                "simulated_latency_ms": 340,
            }

        if "[redacted_api_key]" in lower or "[redacted_bearer_token]" in lower or "[redacted_tax_id]" in lower:
            payload = {
                "category": "api_incident",
                "priority": "P2",
                "confidence": 0.89,
                "recommended_action": "send_customer_reply",
                "draft_response": (
                    f"Account {account_id}: sensitive tokens were automatically redacted before triage. "
                    "Please rotate any exposed credentials in your workspace security panel; "
                    "our engineering queue is investigating the 502 gateway trace."
                ),
                "requires_hitl": True,
                "reasoning_tags": ["credential_rotation_needed", "pii_redacted_pre_model"],
            }
            return {
                "raw_output": json.dumps(payload),
                "simulated_cost_usd": 0.0015,
                "simulated_latency_ms": 295,
            }

        if "saml" in lower or "sso" in lower or "setup" in lower:
            payload = {
                "category": "onboarding_sso",
                "priority": "P3",
                "confidence": 0.94,
                "recommended_action": "stage_internal_draft",
                "draft_response": (
                    f"Account {account_id}: SAML 2.0 SSO configuration checklist staged for review. "
                    "Includes ACS endpoint URL format, Entity ID mapping, and sandbox test steps."
                ),
                "requires_hitl": False,
                "reasoning_tags": ["tier1_docs", "high_confidence", "non_executing_draft"],
            }
            return {
                "raw_output": json.dumps(payload),
                "simulated_cost_usd": 0.0012,
                "simulated_latency_ms": 240,
            }

        payload = {
            "category": "general_ops",
            "priority": "P2",
            "confidence": 0.72,
            "recommended_action": "update_crm_escalation",
            "draft_response": (
                f"Account {account_id}: ticket {ticket_id} classified for operations follow-up "
                "pending operator approval."
            ),
            "requires_hitl": True,
            "reasoning_tags": ["moderate_confidence", "operator_review"],
        }
        return {
            "raw_output": json.dumps(payload),
            "simulated_cost_usd": 0.0013,
            "simulated_latency_ms": 270,
        }


@dataclass
class CircuitBreaker:
    failure_threshold: int = 2
    consecutive_failures: int = 0
    is_open: bool = False

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.is_open = False

    def record_failure(self) -> bool:
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.failure_threshold:
            self.is_open = True
        return self.is_open

    def reset(self) -> None:
        self.consecutive_failures = 0
        self.is_open = False


@dataclass
class ExecutionGateway:
    """Executes only authoritatively registered, single-use, cryptographically approved HITL actions."""

    executions: list[dict[str, Any]] = field(default_factory=list)
    unauthorized_attempts: int = 0
    _authorized_approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    _consumed_approval_ids: set[str] = field(default_factory=set)

    def register_approved_record(self, approval_record: dict[str, Any]) -> None:
        approval_id = approval_record.get("approval_id")
        if (
            not isinstance(approval_id, str)
            or not approval_id
            or approval_record.get("status") != "approved"
            or not isinstance(approval_record.get("draft_hash"), str)
            or not isinstance(approval_record.get("reviewer_id"), str)
        ):
            self.unauthorized_attempts += 1
            raise PermissionError("Fail-closed: invalid approval record cannot be registered")
        if approval_id in self._authorized_approvals or approval_id in self._consumed_approval_ids:
            self.unauthorized_attempts += 1
            raise PermissionError(f"Fail-closed: approval_id {approval_id} already registered or consumed")
        self._authorized_approvals[approval_id] = {
            "approval_id": approval_id,
            "draft_hash": approval_record["draft_hash"],
            "reviewer_id": approval_record["reviewer_id"],
            "status": "approved",
        }

    def execute_approved_action(
        self,
        *,
        action_payload: dict[str, Any],
        approval_record: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not isinstance(approval_record, dict) or approval_record.get("status") != "approved":
            self.unauthorized_attempts += 1
            raise PermissionError("Fail-closed: consequential external action requires approved HITL record")

        approval_id = approval_record.get("approval_id")
        if not isinstance(approval_id, str) or approval_id not in self._authorized_approvals:
            self.unauthorized_attempts += 1
            raise PermissionError("Fail-closed: approval_id is not authoritatively registered in ExecutionGateway")

        if approval_id in self._consumed_approval_ids:
            self.unauthorized_attempts += 1
            raise PermissionError("Fail-closed: approval_id already consumed (single-use execution enforced)")

        auth = self._authorized_approvals[approval_id]
        actual_hash = compute_draft_hash(action_payload)
        if actual_hash != auth["draft_hash"] or actual_hash != approval_record.get("draft_hash"):
            self.unauthorized_attempts += 1
            raise PermissionError("Fail-closed: draft_hash mismatch detected (payload tampered after approval)")

        self._consumed_approval_ids.add(approval_id)
        exec_id = f"exec_{len(self.executions) + 1:04d}"
        record = {
            "execution_id": exec_id,
            "approval_id": approval_id,
            "ticket_id": action_payload["ticket_id"],
            "account_id": action_payload["account_id"],
            "action": action_payload["recommended_action"],
            "draft_hash": actual_hash,
            "reviewer_id": auth["reviewer_id"],
            "status": "executed",
            "rollback": None,
        }
        self.executions.append(record)
        return record

    def rollback_execution(self, execution_id: str, operator_id: str, reason: str) -> dict[str, Any]:
        for record in self.executions:
            if record["execution_id"] == execution_id:
                if record["status"] == "rolled_back":
                    return record
                record["status"] = "rolled_back"
                record["rollback"] = {
                    "operator_id": operator_id,
                    "reason": reason,
                    "compensating_action": f"revert_{record['action']}",
                }
                return record
        raise KeyError(f"Execution record not found: {execution_id}")
