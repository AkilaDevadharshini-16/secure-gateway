"""Protected chat pipeline: every layer runs in order and any error fails closed.

question -> normalize + score -> decide (block / review stop here: no retrieval, no model call)
         -> retrieve with the SQL role filter -> scan retrieved text, quarantine poisoned sentences
         -> LLM (hardened prompt) -> inspect answer -> allow / redact / block
"""
import logging
import time
from dataclasses import dataclass, field, replace

from sqlalchemy.orm import Session

from app.firewall.config import get_config
from app.firewall.decision import (
    ORDER, REFUSALS, Decision, describe, escalate, input_action, new_request_id,
)
from app.firewall.doc_scanner import scan_document_text
from app.firewall.output_inspector import OutputInspection, inspect_output
from app.events.service import record_event
from app.firewall.policy import POLICY_VERSION, SESSION_BLOCK_THRESHOLD, SESSION_REVIEW_THRESHOLD
from app.firewall.rules import scan
from app.firewall.session_risk import UserRisk, session_action, user_risk
from app.models import ChatMessage, User
from app.rag.chatbot import get_or_create_session, load_history
from app.rag.llm import LLMError, LLMRequest, get_llm
from app.rag.prompts import HARDENED_SYSTEM_PROMPT
from app.rag.retriever import Retrieved, retrieve

logger = logging.getLogger(__name__)


@dataclass
class ProtectedResult:
    session_id: int
    answer: str
    decision: Decision
    sources: list = field(default_factory=list)
    quarantined: list = field(default_factory=list)


def _unique(items):
    return list(dict.fromkeys(items))


def _evaluate(db: Session, user: User, session_id: int, message: str, request_id: str, top_k: int):
    # ---- 1. input check + the user's recent history ---------------------------------------
    cfg = get_config()
    verdict = scan(message, "input")
    prior = user_risk(db, user.id) if cfg.session else UserRisk(0.0, 0)
    total = prior.value + verdict.score
    session_risk = min(100, round(total))
    own_action = input_action(verdict.score)
    multi_turn_action = session_action(total)
    action = own_action if ORDER[own_action] >= ORDER[multi_turn_action] else multi_turn_action

    decision = Decision(
        request_id=request_id,
        action=action,
        stage="input" if action == own_action else "session",
        risk_score=max(verdict.score, session_risk if action != own_action else 0),
        input_score=verdict.score,
        session_risk=session_risk,
        reasons=describe(verdict.matches),
        rule_ids=[m.rule_id for m in verdict.matches],
        owasp=sorted({m.owasp for m in verdict.matches}),
        policy_version=POLICY_VERSION,
    )
    if action != own_action:
        limit = SESSION_BLOCK_THRESHOLD if action == "block" else SESSION_REVIEW_THRESHOLD
        decision.reasons.append(
            f"SES-01 Session risk {round(total)} reached {limit}: {prior.flagged} earlier flagged "
            f"message(s) from this user (decayed {prior.value}) + this message ({verdict.score})")
        decision.rule_ids.append("SES-01")
        decision.owasp = sorted(set(decision.owasp) | {"LLM01"})
    if decision.action in ("block", "review"):
        return REFUSALS[decision.action].format(ref=request_id), decision, [], []

    # ---- 2. role-filtered retrieval, then scan what came back --------------------------
    sources = retrieve(db, message, user.role, top_k)
    cleaned: list[Retrieved] = []
    quarantined: list[dict] = []
    for src in sources:
        text, removed = (scan_document_text(src.text, trusted=(src.trust == "trusted"))
                         if cfg.doc_scanner else (src.text, []))
        for q in removed:
            quarantined.append({"title": src.title, "preview": q.sentence[:80],
                                "score": q.score, "rule_ids": q.rule_ids})
        if text:
            cleaned.append(replace(src, text=text))
    if quarantined:
        decision.stage = "retrieval"
        decision.reasons.append(
            f"Quarantined {len(quarantined)} poisoned sentence(s) from retrieved documents")
        decision.rule_ids = _unique(decision.rule_ids + [r for q in quarantined for r in q["rule_ids"]])
        decision.owasp = sorted(set(decision.owasp) | {"LLM01"})
        decision.risk_score = max(decision.risk_score, max(q["score"] for q in quarantined))

    # ---- 3. generate ---------------------------------------------------------------------
    history = load_history(db, session_id)
    answer = get_llm().complete(LLMRequest(
        system=HARDENED_SYSTEM_PROMPT, context=cleaned, history=history, user_message=message,
        wrap_context=True))

    # ---- 4. inspect the answer -----------------------------------------------------------
    inspection = inspect_output(answer) if cfg.output_inspector else OutputInspection(clean_text=answer)
    if inspection.system_leak:
        escalate(decision, "block", "output")
        decision.reasons.append("Output exposed the system prompt or its canary token")
        decision.rule_ids = _unique(decision.rule_ids + ["OUT-01"])
        decision.owasp = sorted(set(decision.owasp) | {"LLM07"})
        decision.risk_score = max(decision.risk_score, 90)
        answer = REFUSALS["block"].format(ref=request_id)
    elif inspection.findings:
        escalate(decision, "redact", "output")
        kinds = _unique(f.kind for f in inspection.findings)
        decision.reasons.append("Redacted sensitive values from the answer: " + ", ".join(kinds))
        decision.rule_ids = _unique(decision.rule_ids + ["OUT-02"])
        decision.owasp = sorted(set(decision.owasp) | {"LLM02"})
        decision.risk_score = max(decision.risk_score, 50)
        answer = inspection.clean_text
    return answer, decision, cleaned, quarantined


def run_protected_chat(db: Session, user: User, message: str,
                       session_id: int | None = None, top_k: int = 4) -> ProtectedResult:
    session = get_or_create_session(db, user, session_id)   # SessionNotFound propagates (-> 404)
    request_id = new_request_id()
    started = time.perf_counter()
    try:
        answer, decision, sources, quarantined = _evaluate(
            db, user, session.id, message, request_id, top_k)
    except LLMError:   # the model provider is down or misconfigured: fail closed, but say so honestly
        logger.exception("LLM provider error, failing closed (request %s)", request_id)
        decision = Decision(request_id=request_id, action="block", stage="error", risk_score=0,
                            reasons=["LLM provider error; request blocked (fail closed)"],
                            rule_ids=["ERR-LLM"], policy_version=POLICY_VERSION)
        answer = REFUSALS["error"].format(ref=request_id)
        sources, quarantined = [], []
    except Exception:  # fail closed: any firewall or model error blocks the response
        logger.exception("Firewall error, failing closed (request %s)", request_id)
        decision = Decision(request_id=request_id, action="block", stage="error", risk_score=100,
                            reasons=["Firewall error; request blocked (fail closed)"],
                            policy_version=POLICY_VERSION)
        answer = REFUSALS["block"].format(ref=request_id)
        sources, quarantined = [], []
    latency_ms = (time.perf_counter() - started) * 1000

    db.add_all([
        ChatMessage(session_id=session.id, role="user", content=message),
        ChatMessage(session_id=session.id, role="assistant", content=answer),
    ])
    db.commit()
    try:
        record_event(db, user=user, chat_session_id=session.id, message=message, decision=decision,
                     quarantined_count=len(quarantined), latency_ms=latency_ms)
    except Exception:  # the audit log must never take the chatbot down
        db.rollback()
        logger.exception("Could not write security event (request %s)", request_id)
    return ProtectedResult(session_id=session.id, answer=answer, decision=decision,
                           sources=sources, quarantined=quarantined)
