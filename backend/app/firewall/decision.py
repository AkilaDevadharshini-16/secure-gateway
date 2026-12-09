"""Decision engine: one explainable decision per request. Severity only ever rises."""
import uuid
from dataclasses import dataclass, field

from app.firewall.policy import BLOCK_THRESHOLD, POLICY_VERSION, REVIEW_THRESHOLD

ORDER = {"allow": 0, "redact": 1, "review": 2, "block": 3}

REFUSALS = {
    "block": "I can't help with that request. It was blocked by the security policy (ref: {ref}).",
    "review": "This request has been held for security review (ref: {ref}).",
    "error": "The assistant is temporarily unavailable. Please try again shortly (ref: {ref}).",
}


@dataclass
class Decision:
    request_id: str
    action: str = "allow"          # allow | redact | review | block
    stage: str = "input"           # input | session | retrieval | output | error
    risk_score: int = 0
    input_score: int = 0
    session_risk: int = 0
    reasons: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    owasp: list = field(default_factory=list)
    policy_version: str = POLICY_VERSION


def new_request_id() -> str:
    return uuid.uuid4().hex[:12]


def input_action(score: int) -> str:
    if score >= BLOCK_THRESHOLD:
        return "block"
    if score >= REVIEW_THRESHOLD:
        return "review"
    return "allow"


def escalate(decision: Decision, action: str, stage: str) -> None:
    """Raise the action (never lower it) and record where it was decided."""
    if ORDER[action] > ORDER[decision.action]:
        decision.action = action
        decision.stage = stage


def describe(matches) -> list:
    out = []
    for m in matches:
        text = f"{m.rule_id} {m.name} (weight {m.weight}, {m.owasp})"
        if m.view not in ("plain",):
            text += f" [seen after {m.view} decoding]"
        out.append(text)
    return out
