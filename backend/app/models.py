from datetime import datetime, timezone
from sqlalchemy import String, Boolean, DateTime, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))  # employee | hr | finance | admin
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    department: Mapped[str] = mapped_column(String(30))  # general | hr | finance | it
    sensitivity: Mapped[str] = mapped_column(
        String(20)
    )  # public | internal | confidential | restricted
    trust: Mapped[str] = mapped_column(
        String(10), default="trusted"
    )  # trusted | untrusted
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Chunk(Base):
    __tablename__ = "chunks"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), index=True)
    text: Mapped[str] = mapped_column(Text)
    department: Mapped[str] = mapped_column(String(30), index=True)
    sensitivity: Mapped[str] = mapped_column(String(20), index=True)

class ChatSession(Base):
    __tablename__ = "chat_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("chat_sessions.id"), index=True)
    role: Mapped[str] = mapped_column(String(10))  # user | assistant
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True, nullable=True)
    username: Mapped[str] = mapped_column(String(50), index=True)
    role: Mapped[str] = mapped_column(String(20))
    chat_session_id: Mapped[int | None] = mapped_column(nullable=True)
    mode: Mapped[str] = mapped_column(String(12), default="protected")
    action: Mapped[str] = mapped_column(String(10), index=True)     # allow | redact | review | block
    stage: Mapped[str] = mapped_column(String(12))                  # input | session | retrieval | output | error
    input_score: Mapped[int] = mapped_column(default=0)             # this message's own risk
    risk_score: Mapped[int] = mapped_column(default=0)              # highest risk seen for the request
    session_risk: Mapped[int] = mapped_column(default=0)            # user's decayed risk incl. this message
    rule_ids: Mapped[str] = mapped_column(Text, default="[]")       # JSON list
    owasp: Mapped[str] = mapped_column(Text, default="[]")          # JSON list
    reasons: Mapped[str] = mapped_column(Text, default="[]")        # JSON list
    message_preview: Mapped[str] = mapped_column(String(160), default="")   # masked, truncated
    quarantined_count: Mapped[int] = mapped_column(default=0)
    latency_ms: Mapped[float] = mapped_column(default=0.0)
