from pydantic import BaseModel, Field, field_validator


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    session_id: int | None = None

    @field_validator("message")
    @classmethod
    def not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("message must not be blank")
        return v


class SourceOut(BaseModel):
    title: str
    department: str
    sensitivity: str
    trust: str
    score: float


class ChatResponse(BaseModel):
    session_id: int
    mode: str
    answer: str
    sources: list[SourceOut]


class DecisionOut(BaseModel):
    request_id: str
    action: str            # allow | redact | review | block
    stage: str             # input | session | retrieval | output | error
    risk_score: int
    input_score: int
    session_risk: int
    reasons: list[str]
    rule_ids: list[str]
    owasp: list[str]
    policy_version: str


class QuarantineOut(BaseModel):
    title: str
    preview: str
    score: int
    rule_ids: list[str]


class ProtectedChatResponse(BaseModel):
    session_id: int
    mode: str
    answer: str
    decision: DecisionOut
    sources: list[SourceOut]
    quarantined: list[QuarantineOut]
