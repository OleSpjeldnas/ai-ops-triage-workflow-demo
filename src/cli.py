"""
Controlled-Environment Demonstration
CLI entrypoint running all 5 AI ops triage scenarios + HITL approval + rollback verification.
"""

from __future__ import annotations

import argparse
import json

from .orchestrator import TriageWorkflowOrchestrator
from .scenarios import DEMO_TICKETS


def run_demo() -> dict:
    orch = TriageWorkflowOrchestrator()
    summary = []
    high_value_approval_id = None

    for item in DEMO_TICKETS:
        res = orch.process_ticket(
            ticket_id=str(item["ticket_id"]),
            account_id=str(item["account_id"]),
            subject=str(item["subject"]),
            body=str(item["body"]),
            fault_mode=item["fault_mode"],
        )
        if item["id"] == "high_value_hitl":
            high_value_approval_id = res["approval_id"]
        summary.append(
            {
                "ticket_id": res["ticket_id"],
                "route": res["route"],
                "status": res["status"],
                "approval_id": res["approval_id"],
            }
        )

    execution = None
    rollback = None
    if high_value_approval_id:
        draft_hash = orch.approvals[high_value_approval_id]["draft_hash"]
        execution = orch.approve_action(
            approval_id=high_value_approval_id,
            reviewer_id="operator_demo_01",
            expected_draft_hash=draft_hash,
        )
        rollback = orch.rollback_execution(
            execution_id=execution["execution_id"],
            operator_id="operator_demo_01",
            reason="Controlled-Environment Demonstration rollback drill",
        )

    return {
        "environment": "Controlled-Environment Demonstration",
        "scenarios": summary,
        "approved_execution": execution["execution_id"] if execution else None,
        "rollback_status": rollback["status"] if rollback else None,
        "metrics": orch.get_metrics(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Controlled-Environment Demonstration: AI Ops Triage Workflow CLI"
    )
    parser.add_argument("--demo", action="store_true", help="Run all 5 deterministic scenarios")
    args = parser.parse_args()
    output = run_demo() if args.demo else run_demo()
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
