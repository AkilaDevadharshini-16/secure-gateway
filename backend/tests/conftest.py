import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.security import hash_password
from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models import User

TEST_PASSWORD = "Pass#1234"
TEST_HASH = hash_password(TEST_PASSWORD)     # bcrypt is slow on purpose: hash once, reuse for every test user


@pytest.fixture(autouse=True)
def force_mock_llm(monkeypatch):
    """Tests must not depend on your .env: always start from the deterministic mock model.
    (Tests that need a fake real provider switch the mode themselves, after this runs.)"""
    monkeypatch.setattr(settings, "llm_mode", "mock")
    monkeypatch.setattr(settings, "llm_model", "")


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    for username, role in [("emp", "employee"), ("hruser", "hr"), ("fin", "finance"), ("boss", "admin")]:
        session.add(User(username=username, password_hash=TEST_HASH, role=role))
    session.commit()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture()
def client(db_session):
    def override():
        yield db_session

    app.dependency_overrides[get_db] = override
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
