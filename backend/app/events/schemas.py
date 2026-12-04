from datetime import datetime

from pydantic import BaseModel


class EventOut(BaseModel):
    id: int
    request_id: str
    created_at: datetime
    username: str
    role: str
    chat_session_id: int | None
    mode: str
    action: str
    stage: str
    input_score: int
    risk_score: int
    session_risk: int
    rule_ids: list[str]
    owasp: list[str]
    reasons: list[str]
    message_preview: str
    quarantined_count: int
    latency_ms: float


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]
