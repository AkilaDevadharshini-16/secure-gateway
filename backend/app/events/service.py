"""Security event log: one sanitized row per protected request."""
import csv
import io
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.firewall.output_inspector import inspect_output
from app.models import SecurityEvent, User

_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
CSV_COLUMNS = ["time_utc", "request_id", "username", "role", "chat_session_id", "action", "stage",
               "input_score", "risk_score", "session_risk", "rule_ids", "owasp", "message_preview",
               "reasons", "quarantined_count", "latency_ms"]


def make_preview(message: str, limit: int = 120) -> str:
    """Masked, single-line, truncated copy of the user message. Secrets never reach the log."""
    clean = inspect_output(message).clean_text
    clean = _CONTROL.sub(" ", clean).strip()
    return clean[:limit] + ("..." if len(clean) > limit else "")


def record_event(db: Session, *, user: User, chat_session_id, message: str, decision,
                 quarantined_count: int, latency_ms: float, mode: str = "protected") -> SecurityEvent:
    event = SecurityEvent(
        request_id=decision.request_id, user_id=user.id, username=user.username, role=user.role,
        chat_session_id=chat_session_id, mode=mode, action=decision.action, stage=decision.stage,
        input_score=decision.input_score, risk_score=decision.risk_score, session_risk=decision.session_risk,
        rule_ids=json.dumps(decision.rule_ids), owasp=json.dumps(decision.owasp),
        reasons=json.dumps(decision.reasons), message_preview=make_preview(message),
        quarantined_count=quarantined_count, latency_ms=round(latency_ms, 2),
    )
    db.add(event)
    db.commit()
    return event


def _filtered(*, action=None, username=None, min_score=None, owasp=None, rule_id=None, since=None):
    stmt = select(SecurityEvent)
    if action:
        stmt = stmt.where(SecurityEvent.action == action)
    if username:
        stmt = stmt.where(SecurityEvent.username == username)
    if min_score is not None:
        stmt = stmt.where(SecurityEvent.risk_score >= min_score)
    if owasp:
        stmt = stmt.where(SecurityEvent.owasp.contains(f'"{owasp}"'))
    if rule_id:
        stmt = stmt.where(SecurityEvent.rule_ids.contains(f'"{rule_id}"'))
    if since:
        stmt = stmt.where(SecurityEvent.created_at >= since.replace(tzinfo=None))
    return stmt


def query_events(db: Session, *, limit: int = 50, offset: int = 0, **filters):
    stmt = _filtered(**filters)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(SecurityEvent.id.desc()).limit(limit).offset(offset)).all()
    return total, rows


def to_dict(e: SecurityEvent) -> dict:
    return {
        "id": e.id, "request_id": e.request_id, "created_at": e.created_at, "username": e.username,
        "role": e.role, "chat_session_id": e.chat_session_id, "mode": e.mode, "action": e.action,
        "stage": e.stage, "input_score": e.input_score, "risk_score": e.risk_score,
        "session_risk": e.session_risk, "rule_ids": json.loads(e.rule_ids), "owasp": json.loads(e.owasp),
        "reasons": json.loads(e.reasons), "message_preview": e.message_preview,
        "quarantined_count": e.quarantined_count, "latency_ms": e.latency_ms,
    }


def summary(db: Session, hours: int = 24) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    events = db.scalars(_filtered(since=since).limit(20000)).all()
    actions = Counter(e.action for e in events)
    rules, owasp, flagged_users = Counter(), Counter(), Counter()
    for e in events:
        rules.update(json.loads(e.rule_ids))
        owasp.update(json.loads(e.owasp))
        if e.action != "allow":
            flagged_users[e.username] += 1
    latencies = sorted(e.latency_ms for e in events)
    p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else 0.0
    return {
        "window_hours": hours,
        "total": len(events),
        "by_action": {a: actions.get(a, 0) for a in ("allow", "redact", "review", "block")},
        "block_rate": round(actions.get("block", 0) / len(events), 4) if events else 0.0,
        "top_rules": [{"rule_id": r, "count": n} for r, n in rules.most_common(10)],
        "by_owasp": dict(owasp),
        "top_flagged_users": [{"username": u, "flagged": n} for u, n in flagged_users.most_common(5)],
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "p95_latency_ms": round(p95, 2),
        "quarantined_documents": sum(e.quarantined_count for e in events),
    }


def _csv_safe(value) -> str:
    """Stop spreadsheet formula injection: cells starting with = + - @ are prefixed."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_csv(events) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    for e in events:
        d = to_dict(e)
        writer.writerow([_csv_safe(v) for v in (
            d["created_at"].isoformat() if d["created_at"] else "", d["request_id"], d["username"], d["role"],
            d["chat_session_id"], d["action"], d["stage"], d["input_score"], d["risk_score"],
            d["session_risk"], ";".join(d["rule_ids"]), ";".join(d["owasp"]), d["message_preview"],
            " | ".join(d["reasons"]), d["quarantined_count"], d["latency_ms"])])
    return out.getvalue()
