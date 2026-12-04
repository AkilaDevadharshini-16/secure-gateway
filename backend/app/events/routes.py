from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.auth.deps import require_roles
from app.database import get_db
from app.events import service
from app.events.schemas import EventOut, EventPage
from app.models import User

router = APIRouter(prefix="/api/events", tags=["events"])
admin_only = require_roles("admin")


def _since(hours: int | None):
    return datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None


@router.get("", response_model=EventPage)
def list_events(
    action: str | None = Query(None, pattern="^(allow|redact|review|block)$"),
    username: str | None = Query(None, max_length=50),
    min_score: int | None = Query(None, ge=0, le=100),
    owasp: str | None = Query(None, pattern="^LLM(0[1-9]|10)$"),
    rule_id: str | None = Query(None, max_length=12),
    hours: int | None = Query(None, ge=1, le=24 * 90),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    total, rows = service.query_events(db, limit=limit, offset=offset, action=action, username=username,
                                       min_score=min_score, owasp=owasp, rule_id=rule_id, since=_since(hours))
    return EventPage(total=total, limit=limit, offset=offset, items=[EventOut(**service.to_dict(r)) for r in rows])


@router.get("/summary")
def events_summary(hours: int = Query(24, ge=1, le=24 * 90), _: User = Depends(admin_only),
                   db: Session = Depends(get_db)):
    return service.summary(db, hours)


@router.get("/export.csv")
def export_events(
    action: str | None = Query(None, pattern="^(allow|redact|review|block)$"),
    hours: int | None = Query(None, ge=1, le=24 * 90),
    _: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    _, rows = service.query_events(db, limit=5000, action=action, since=_since(hours))
    return Response(service.export_csv(rows), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="security_events.csv"'})
