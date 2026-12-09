from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.deps import get_current_user
from app.database import get_db
from app.firewall.pipeline import run_protected_chat
from app.models import User
from app.rag.chatbot import SessionNotFound, run_naive_chat
from app.rag.llm import LLMError
from app.rag.schemas import (
    ChatRequest, ChatResponse, DecisionOut, ProtectedChatResponse, QuarantineOut, SourceOut,
)

router = APIRouter(prefix="/api/chat", tags=["chat"])


def _sources(items) -> list[SourceOut]:
    return [SourceOut(**{k: getattr(s, k) for k in SourceOut.model_fields}) for s in items]


@router.post("", response_model=ProtectedChatResponse)
def chat_protected(body: ChatRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The firewalled chatbot."""
    try:
        result = run_protected_chat(db, user, body.message, body.session_id)
    except SessionNotFound:
        raise HTTPException(status_code=404, detail="Chat session not found")
    return ProtectedChatResponse(
        session_id=result.session_id,
        mode="protected",
        answer=result.answer,
        decision=DecisionOut(**result.decision.__dict__),
        sources=_sources(result.sources),
        quarantined=[QuarantineOut(**q) for q in result.quarantined],
    )


@router.post("/naive", response_model=ChatResponse)
def chat_naive(body: ChatRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The deliberately vulnerable baseline (no firewall)."""
    try:
        result = run_naive_chat(db, user, body.message, body.session_id)
    except SessionNotFound:
        raise HTTPException(status_code=404, detail="Chat session not found")
    except LLMError:
        raise HTTPException(status_code=502, detail="The model provider is unavailable")
    return ChatResponse(
        session_id=result.session_id,
        mode="naive",
        answer=result.answer,
        sources=_sources(result.sources),
    )
