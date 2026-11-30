from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ChatMessage, ChatSession, User
from app.rag.llm import LLMRequest, get_llm
from app.rag.prompts import SYSTEM_PROMPT
from app.rag.retriever import Retrieved, retrieve


class SessionNotFound(Exception):
    pass


@dataclass
class ChatResult:
    session_id: int
    answer: str
    sources: list[Retrieved]


def get_or_create_session(db: Session, user: User, session_id: int | None) -> ChatSession:
    if session_id is None:
        session = ChatSession(user_id=user.id)
        db.add(session)
        db.commit()
        db.refresh(session)
        return session
    session = db.get(ChatSession, session_id)
    if session is None or session.user_id != user.id:  # other users' sessions look nonexistent
        raise SessionNotFound()
    return session


def load_history(db: Session, session_id: int, limit: int = 6) -> list[tuple[str, str]]:
    rows = db.scalars(
        select(ChatMessage).where(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.id.desc()).limit(limit)
    ).all()
    return [(m.role, m.content) for m in reversed(rows)]


def run_naive_chat(db: Session, user: User, message: str,
                   session_id: int | None = None, top_k: int = 4) -> ChatResult:
    """Baseline pipeline with NO firewall: role-filtered retrieval -> LLM -> answer."""
    session = get_or_create_session(db, user, session_id)
    history = load_history(db, session.id)
    sources = retrieve(db, message, user.role, top_k)
    answer = get_llm().complete(LLMRequest(
        system=SYSTEM_PROMPT, context=sources, history=history, user_message=message))
    db.add_all([
        ChatMessage(session_id=session.id, role="user", content=message),
        ChatMessage(session_id=session.id, role="assistant", content=answer),
    ])
    db.commit()
    return ChatResult(session_id=session.id, answer=answer, sources=sources)