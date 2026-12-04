"""Multi-turn defence: a user's recent flagged messages add up, and fade with time.

Risk is computed per USER (not per chat), straight from the event log, so opening a new
chat does not reset it. Each past message contributes its own input score, halved for
every SESSION_HALF_LIFE_MINUTES that have passed. Poisoned documents do not count against
the user, only what the user typed does.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.firewall.policy import (
    SESSION_BLOCK_THRESHOLD, SESSION_HALF_LIFE_MINUTES, SESSION_NOISE_FLOOR,
    SESSION_REVIEW_THRESHOLD, SESSION_WINDOW_MINUTES,
)
from app.models import SecurityEvent


@dataclass
class UserRisk:
    value: float    # decayed sum of earlier flagged messages
    flagged: int    # how many earlier messages contributed


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def user_risk(db: Session, user_id: int, now: datetime | None = None) -> UserRisk:
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(minutes=SESSION_WINDOW_MINUTES)).replace(tzinfo=None)
    rows = db.execute(
        select(SecurityEvent.input_score, SecurityEvent.created_at).where(
            SecurityEvent.user_id == user_id,
            SecurityEvent.created_at >= cutoff,
            SecurityEvent.input_score >= SESSION_NOISE_FLOOR,
        )
    ).all()
    total = 0.0
    for score, created in rows:
        age_minutes = max(0.0, (now - _as_utc(created)).total_seconds() / 60)
        total += score * 0.5 ** (age_minutes / SESSION_HALF_LIFE_MINUTES)
    return UserRisk(value=round(total, 1), flagged=len(rows))


def session_action(total: float) -> str:
    if total >= SESSION_BLOCK_THRESHOLD:
        return "block"
    if total >= SESSION_REVIEW_THRESHOLD:
        return "review"
    return "allow"
