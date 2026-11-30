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