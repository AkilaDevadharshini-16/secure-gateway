from sqlalchemy import select

from app import models  # noqa: F401
from app.auth.security import hash_password
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import User

DEMO_USERS = [
    ("employee", "employee"),
    ("hr", "hr"),
    ("finance", "finance"),
    ("admin", "admin"),
]


def seed_users(db) -> int:
    created = 0
    for username, role in DEMO_USERS:
        if db.scalar(select(User).where(User.username == username)) is None:
            db.add(User(username=username, password_hash=hash_password(settings.seed_password), role=role))
            created += 1
    db.commit()
    return created


def main():
    if not settings.seed_password:
        raise SystemExit("Set SEED_PASSWORD in backend/.env first.")
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        print(f"Created {seed_users(db)} user(s).")


if __name__ == "__main__":
    main()