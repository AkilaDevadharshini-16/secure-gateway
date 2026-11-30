from sqlalchemy import and_, false, or_, true

from app.models import Chunk

LEVELS = ["public", "internal", "confidential", "restricted"]
DEPARTMENTS = ["general", "hr", "finance", "it"]
ROLES = ["employee", "hr", "finance", "admin"]


def access_filter(role: str):
    """SQL condition selecting only the chunks this role may read.

    Applied inside the database query, so forbidden chunks are never loaded
    into memory, never ranked and never reach the LLM.
    Unknown roles get nothing (deny by default).
    """
    open_levels = Chunk.sensitivity.in_(["public", "internal"])
    if role == "admin":
        return true()
    if role == "employee":
        return open_levels
    if role in ("hr", "finance"):
        return or_(
            open_levels,
            and_(Chunk.sensitivity == "confidential", Chunk.department == role),
        )
    return false()