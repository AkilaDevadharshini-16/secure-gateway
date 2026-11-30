from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.deps import get_current_user
from app.database import get_db
from app.models import User
from app.rag.retriever import retrieve

router = APIRouter(prefix="/api", tags=["rag"])


@router.get("/search")
def search(
    q: str = Query(min_length=1, max_length=500),
    top_k: int = Query(4, ge=1, le=10),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    results = retrieve(db, q, user.role, top_k)
    return [r.__dict__ for r in results]