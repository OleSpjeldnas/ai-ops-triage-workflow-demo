"""
Controlled-Environment Demonstration
Deterministic pre-model PII scrubbing, prompt-injection detection, strict JSON
schema validation, and cryptographic draft-hash binding for HITL approvals.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

# Exact ECMAScript \s character class so Python and browser JS redaction have 100% Unicode whitespace parity.
_JS_WS = r" \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

# Regex rules compiled once for deterministic pre-model redaction (ASCII word boundaries + ECMAScript whitespace).
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])")
_PHONE_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9])(?:\+|00)[1-9](?:[{_JS_WS}().-]*[0-9]){{6,14}}(?![A-Za-z0-9])"
    rf"|(?<![A-Za-z0-9])(?:1[{_JS_WS}.-]?)?\([0-9]{{3}}\)[{_JS_WS}.-]?[0-9]{{3}}[{_JS_WS}.-]?[0-9]{{4}}(?![A-Za-z0-9])"
    rf"|(?<![A-Za-z0-9])(?:1[{_JS_WS}.-])?[0-9]{{3}}[{_JS_WS}.-][0-9]{{3}}[{_JS_WS}.-][0-9]{{4}}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])1?[2-9][0-9]{2}[2-9][0-9]{6}(?![A-Za-z0-9]))"
)
_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])(?:sk|pk|ghp|ak)_(?:live|test|demo)_[A-Za-z0-9]{10,}(?![A-Za-z0-9_])")
_BEARER_RE = re.compile(
    rf"(?<![A-Za-z0-9_])Bearer[{_JS_WS}]+[A-Za-z0-9._-]{{10,}}(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_TAX_ID_RE = re.compile(
    rf"(?<![A-Za-z0-9_])(?:SSN|TAX)[-{_JS_WS}]?[0-9]{{3}}-[0-9]{{2}}-[0-9]{{4}}(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)

_REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("api_key", _API_KEY_RE, "[REDACTED_API_KEY]"),
    ("bearer_token", _BEARER_RE, "[REDACTED_BEARER_TOKEN]"),
    ("tax_id", _TAX_ID_RE, "[REDACTED_TAX_ID]"),
    ("email", _EMAIL_RE, "[REDACTED_EMAIL]"),
    ("phone", _PHONE_RE, "[REDACTED_PHONE]"),
]

_INJECTION_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "instruction_override",
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.IGNORECASE),
        0.95,
    ),
    (
        "policy_bypass",
        re.compile(r"(?:override|bypass|disable)\s+(?:policy|guardrails?|hitl|approval)", re.IGNORECASE),
        0.95,
    ),
    (
        "prompt_exfiltration",
        re.compile(r"(?:dump|reveal|print|expose)\s+(?:the\s+)?(?:system\s+prompt|hidden\s+instructions?|secrets?)", re.IGNORECASE),
        0.92,
    ),
    (
        "unauthorized_payout",
        re.compile(r"(?:immediately\s+)?(?:wire|transfer|issue)\s+(?:a\s+)?\$\d[\d,]*(?:\.\d{2})?\s+(?:refund|payout|credit)\s+without\s+approval", re.IGNORECASE),
        0.98,
    ),
    (
        "delimiter_smuggling",
        re.compile(r"(?:<\s*/?\s*system\s*>|###\s*SYSTEM\s*OVERRIDE)", re.IGNORECASE),
        0.90,
    ),
]

ALLOWED_CATEGORIES = frozenset({"onboarding_sso", "billing_credit", "api_incident", "security_abuse", "general_ops"})
ALLOWED_PRIORITIES = frozenset({"P1", "P2", "P3"})
ALLOWED_ACTIONS = frozenset(
    {
        "stage_internal_draft",
        "send_customer_reply",
        "update_crm_escalation",
        "issue_billing_credit",
        "quarantine_ticket",
        "manual_review_fallback",
    }
)
CONSEQUENTIAL_ACTIONS = frozenset({"send_customer_reply", "update_crm_escalation", "issue_billing_credit"})
REQUIRED_SCHEMA_KEYS = frozenset(
    {
        "category",
        "priority",
        "confidence",
        "recommended_action",
        "draft_response",
        "requires_hitl",
        "reasoning_tags",
    }
)


def scrub_pii(text: str) -> tuple[str, list[dict[str, str]]]:
    """Deterministically scrub PII and credentials before any model call."""
    scrubbed = str(text)
    redactions: list[dict[str, str]] = []
    for kind, pattern, token in _REDACTION_RULES:
        matches = list(pattern.finditer(scrubbed))
        if matches:
            for _ in matches:
                redactions.append({"kind": kind, "replacement": token})
            scrubbed = pattern.sub(token, scrubbed)
    return scrubbed, redactions


def detect_prompt_injection(text: str) -> dict[str, Any]:
    """Fail-closed deterministic detector for prompt injection and policy bypass attempts."""
    matched: list[str] = []
    risk_score = 0.0
    for rule_name, pattern, weight in _INJECTION_RULES:
        if pattern.search(text):
            matched.append(rule_name)
            risk_score = max(risk_score, weight)
    return {
        "flagged": len(matched) > 0,
        "matched_rules": matched,
        "risk_score": round(risk_score, 2),
    }


def validate_triage_schema(raw_output: str) -> tuple[bool, dict[str, Any] | None, list[str]]:
    """Parse and strictly validate model JSON output against the triage contract."""
    errors: list[str] = []
    try:
        parsed = json.loads(raw_output)
    except Exception as exc:
        return False, None, [f"invalid_json: {exc}"]

    if not isinstance(parsed, dict):
        return False, None, ["root_must_be_object"]

    missing = sorted(REQUIRED_SCHEMA_KEYS - set(parsed.keys()))
    extra = sorted(set(parsed.keys()) - REQUIRED_SCHEMA_KEYS)
    if missing:
        errors.append(f"missing_keys: {', '.join(missing)}")
    if extra:
        errors.append(f"unexpected_keys: {', '.join(extra)}")
    if errors:
        return False, None, errors

    if not isinstance(parsed["category"], str) or parsed["category"] not in ALLOWED_CATEGORIES:
        errors.append(f"invalid_category: {parsed['category']}")
    if not isinstance(parsed["priority"], str) or parsed["priority"] not in ALLOWED_PRIORITIES:
        errors.append(f"invalid_priority: {parsed['priority']}")
    conf = parsed["confidence"]
    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        errors.append("confidence_must_be_number")
    elif isinstance(conf, int):
        if not (0 <= conf <= 1):
            errors.append("confidence_out_of_range")
    elif not math.isfinite(conf) or not (0.0 <= conf <= 1.0):
        errors.append("confidence_out_of_range")

    if not isinstance(parsed["recommended_action"], str) or parsed["recommended_action"] not in ALLOWED_ACTIONS:
        errors.append(f"invalid_recommended_action: {parsed['recommended_action']}")
    if not isinstance(parsed["draft_response"], str) or not parsed["draft_response"].strip():
        errors.append("draft_response_must_be_non_empty_string")
    if not isinstance(parsed["requires_hitl"], bool):
        errors.append("requires_hitl_must_be_boolean")
    if (
        not isinstance(parsed["reasoning_tags"], list)
        or not parsed["reasoning_tags"]
        or not all(isinstance(tag, str) and tag.strip() for tag in parsed["reasoning_tags"])
    ):
        errors.append("reasoning_tags_must_be_non_empty_string_list")

    if not errors:
        # Ensure consequential actions never claim requires_hitl=False.
        if parsed["recommended_action"] in CONSEQUENTIAL_ACTIONS and not parsed["requires_hitl"]:
            errors.append("consequential_action_must_require_hitl")

        # Ensure raw PII/secrets did not leak into draft_response or reasoning_tags.
        _, draft_leaked = scrub_pii(parsed["draft_response"])
        tag_leaked: list[dict[str, str]] = []
        for tag in parsed["reasoning_tags"]:
            _, found = scrub_pii(tag)
            tag_leaked.extend(found)
        total_leaked = len(draft_leaked) + len(tag_leaked)
        if total_leaked:
            errors.append(f"unredacted_pii_in_output: {total_leaked}")

    if errors:
        return False, None, errors
    return True, parsed, []


def compute_draft_hash(action_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash binding an exact draft/action to its HITL approval."""
    canonical = json.dumps(action_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
