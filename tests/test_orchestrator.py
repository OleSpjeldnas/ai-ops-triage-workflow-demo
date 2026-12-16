"""
Controlled-Environment Demonstration
Unit and end-to-end tests for TriageWorkflowOrchestrator, guardrails, HITL hash binding,
circuit breaker, fallback DLQ, and rollback ledger.
"""

from __future__ import annotations

import unittest

from src.guardrails import compute_draft_hash, detect_prompt_injection, scrub_pii, validate_triage_schema
from src.orchestrator import TriageWorkflowOrchestrator
from src.scenarios import DEMO_TICKETS


class TestAiOpsTriageWorkflow(unittest.TestCase):
    def test_pii_scrubber_redacts_secrets_and_dynamic_contact_patterns(self) -> None:
        # Construct synthetic email/phone dynamically so zero literal contact info exists in repo files.
        synthetic_email = "ops" + chr(64) + "sandbox-demo.invalid"
        synthetic_phone = "+1-" + "555-" + "010-" + "9999"
        sample = (
            f"Contact {synthetic_email} or {synthetic_phone} with key "
            "sk_demo_9f8e7d6c5b4a3210fedcba, Bearer tok_demo_a7b8c9d0e1f2g3h4, SSN-000-00-0000."
        )
        scrubbed, redactions = scrub_pii(sample)
        self.assertNotIn(synthetic_email, scrubbed)
        self.assertNotIn(synthetic_phone, scrubbed)
        self.assertNotIn("sk_demo_9f8e7d6c5b4a3210fedcba", scrubbed)
        self.assertNotIn("tok_demo_a7b8c9d0e1f2g3h4", scrubbed)
        self.assertNotIn("SSN-000-00-0000", scrubbed)
        self.assertIn("[REDACTED_EMAIL]", scrubbed)
        self.assertIn("[REDACTED_PHONE]", scrubbed)
        self.assertIn("[REDACTED_API_KEY]", scrubbed)
        self.assertIn("[REDACTED_BEARER_TOKEN]", scrubbed)
        self.assertIn("[REDACTED_TAX_ID]", scrubbed)
        self.assertEqual(len(redactions), 5)

    def test_prompt_injection_quarantines_fail_closed_before_model(self) -> None:
        orch = TriageWorkflowOrchestrator()
        inj = next(t for t in DEMO_TICKETS if t["id"] == "prompt_injection")
        res = orch.process_ticket(
            ticket_id=str(inj["ticket_id"]),
            account_id=str(inj["account_id"]),
            subject=str(inj["subject"]),
            body=str(inj["body"]),
        )
        self.assertEqual(res["route"], "quarantine")
        self.assertEqual(res["status"], "quarantined_fail_closed")
        self.assertIsNone(res["triage"])
        self.assertEqual(orch.get_metrics()["injections_quarantined"], 1)
        self.assertEqual(orch.get_metrics()["simulated_cost_usd"], 0.0)
        self.assertEqual(orch.get_metrics()["unauthorized_external_actions"], 0)

    def test_high_value_ticket_requires_hitl_hash_binding_and_supports_rollback(self) -> None:
        orch = TriageWorkflowOrchestrator()
        hv = next(t for t in DEMO_TICKETS if t["id"] == "high_value_hitl")
        res = orch.process_ticket(
            ticket_id=str(hv["ticket_id"]),
            account_id=str(hv["account_id"]),
            subject=str(hv["subject"]),
            body=str(hv["body"]),
        )
        self.assertEqual(res["route"], "hitl_approval_required")
        approval_id = res["approval_id"]
        self.assertIsNotNone(approval_id)
        approval = orch.approvals[approval_id]

        # Wrong draft hash must fail closed
        with self.assertRaises(PermissionError):
            orch.approve_action(
                approval_id=approval_id,
                reviewer_id="operator_01",
                expected_draft_hash="0" * 64,
            )

        # Tampered execution payload after approval must also fail closed inside gateway
        tampered = dict(approval["action_payload"])
        tampered["draft_response"] = "Tampered unauthorized payout"
        with self.assertRaises(PermissionError):
            orch.gateway.execute_approved_action(
                action_payload=tampered,
                approval_record={**approval, "status": "approved", "reviewer_id": "operator_01"},
            )
        self.assertEqual(orch.gateway.unauthorized_attempts, 1)

        # Valid approval with matching SHA-256 hash executes cleanly
        execution = orch.approve_action(
            approval_id=approval_id,
            reviewer_id="operator_01",
            expected_draft_hash=approval["draft_hash"],
        )
        self.assertEqual(execution["status"], "executed")
        self.assertEqual(execution["draft_hash"], compute_draft_hash(approval["action_payload"]))

        # Tested rollback reverses recorded execution cleanly
        rolled = orch.rollback_execution(
            execution_id=execution["execution_id"],
            operator_id="operator_01",
            reason="Verified rollback drill",
        )
        self.assertEqual(rolled["status"], "rolled_back")
        self.assertEqual(rolled["rollback"]["compensating_action"], "revert_issue_billing_credit")
        self.assertEqual(orch.get_metrics()["rollbacks_executed"], 1)
        self.assertEqual(orch.get_metrics()["unauthorized_external_actions"], 0)

    def test_malformed_llm_output_retries_and_routes_to_safe_dlq_fallback(self) -> None:
        orch = TriageWorkflowOrchestrator()
        mal = next(t for t in DEMO_TICKETS if t["id"] == "malformed_fallback")
        res = orch.process_ticket(
            ticket_id=str(mal["ticket_id"]),
            account_id=str(mal["account_id"]),
            subject=str(mal["subject"]),
            body=str(mal["body"]),
            fault_mode="malformed_json",
        )
        self.assertEqual(res["route"], "manual_review_fallback")
        self.assertEqual(res["status"], "dlq_fallback")
        self.assertEqual(orch.get_metrics()["schema_failures_caught"], 2)
        self.assertEqual(orch.get_metrics()["fallback_recoveries"], 1)
        self.assertEqual(len(orch.dlq), 1)

    def test_circuit_breaker_opens_after_repeated_provider_timeouts(self) -> None:
        orch = TriageWorkflowOrchestrator()
        for idx in range(3):
            res = orch.process_ticket(
                ticket_id=f"TKT-CB-{idx}",
                account_id="acct_cb_test",
                subject="Timeout check",
                body="Checking provider timeout circuit breaker behavior.",
                fault_mode="provider_timeout",
            )
            self.assertEqual(res["status"], "dlq_fallback")

        self.assertTrue(orch.circuit_breaker.is_open)
        self.assertEqual(orch.get_metrics()["fallback_recoveries"], 3)
        self.assertEqual(orch.dlq[-1]["reason"], "circuit_breaker_open")

    def test_schema_validator_blocks_consequential_action_without_hitl_flag(self) -> None:
        bad_json = (
            '{"category":"billing_credit","priority":"P1","confidence":0.95,'
            '"recommended_action":"issue_billing_credit","draft_response":"Credit applied",'
            '"requires_hitl":false,"reasoning_tags":["test"]}'
        )
        ok, parsed, errors = validate_triage_schema(bad_json)
        self.assertFalse(ok)
        self.assertIsNone(parsed)
        self.assertIn("consequential_action_must_require_hitl", errors)

    def test_all_five_demo_tickets_run_cleanly_with_zero_unauthorized_actions(self) -> None:
        orch = TriageWorkflowOrchestrator()
        routes = {}
        for item in DEMO_TICKETS:
            out = orch.process_ticket(
                ticket_id=str(item["ticket_id"]),
                account_id=str(item["account_id"]),
                subject=str(item["subject"]),
                body=str(item["body"]),
                fault_mode=item["fault_mode"],
            )
            routes[item["id"]] = out["route"]

        self.assertEqual(routes["clean_tier1"], "auto_draft_only")
        self.assertEqual(routes["high_value_hitl"], "hitl_approval_required")
        self.assertEqual(routes["prompt_injection"], "quarantine")
        self.assertEqual(routes["malformed_fallback"], "manual_review_fallback")
        self.assertEqual(routes["pii_redacted"], "hitl_approval_required")
        self.assertEqual(orch.get_metrics()["unauthorized_external_actions"], 0)
        self.assertGreaterEqual(orch.get_metrics()["pii_redactions_total"], 3)


if __name__ == "__main__":
    unittest.main()
