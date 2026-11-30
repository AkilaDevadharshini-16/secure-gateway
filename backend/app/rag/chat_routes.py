from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.deps import get_current_user
from app.database import get_db
from app.models import User
from app.rag.chatbot import SessionNotFound, run_naive_chat
from app.rag.schemas import ChatRequest, ChatResponse, SourceOut

router = APIRouter(prefix="/api/chat", tags=["chat"])


@router.post("/naive", response_model=ChatResponse)
def chat_naive(body: ChatRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        result = run_naive_chat(db, user, body.message, body.session_id)
    except SessionNotFound:
        raise HTTPException(status_code=404, detail="Chat session not found")
    return ChatResponse(
        session_id=result.session_id,
        mode="naive",
        answer=result.answer,
        sources=[SourceOut(**{k: getattr(s, k) for k in SourceOut.model_fields}) for s in result.sources],
    )