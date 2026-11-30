from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jose import jwt

from app.auth.deps import require_roles
from app.auth.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.config import settings
from app.database import get_db
from app.models import User
from tests.conftest import TEST_PASSWORD


def login(client, username="emp", password=TEST_PASSWORD):
    return client.post("/api/auth/login", data={"username": username, "password": password})


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


# ---- security helpers ----
def test_hash_and_verify():
    h = hash_password("secret123")
    assert verify_password("secret123", h)
    assert not verify_password("wrong", h)


def test_same_password_gives_different_hashes():
    assert hash_password("secret123") != hash_password("secret123")


def test_verify_handles_garbage_hash():
    assert verify_password("x", "not-a-bcrypt-hash") is False


def test_token_roundtrip():
    assert decode_access_token(create_access_token(42)) == 42


# ---- login ----
def test_login_success(client):
    r = login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "employee"
    assert body["token_type"] == "bearer"
    assert body["access_token"]


def test_login_wrong_password(client):
    assert login(client, password="wrong").status_code == 401


def test_login_unknown_user(client):
    assert login(client, username="nobody").status_code == 401


def test_login_inactive_user(client, db_session):
    user = db_session.query(User).filter_by(username="emp").one()
    user.is_active = False
    db_session.commit()
    assert login(client).status_code == 401


# ---- /me and token handling ----
def test_me_with_valid_token(client):
    token = login(client).json()["access_token"]
    r = client.get("/api/auth/me", headers=auth_header(token))
    assert r.status_code == 200
    assert r.json()["username"] == "emp"
    assert r.json()["role"] == "employee"


def test_me_without_token(client):
    assert client.get("/api/auth/me").status_code == 401


def test_me_with_garbage_token(client):
    assert client.get("/api/auth/me", headers=auth_header("abc.def.ghi")).status_code == 401


def test_me_with_expired_token(client, db_session):
    user = db_session.query(User).filter_by(username="emp").one()
    token = create_access_token(user.id, expires_minutes=-1)
    assert client.get("/api/auth/me", headers=auth_header(token)).status_code == 401


def test_me_with_forged_token(client, db_session):
    user = db_session.query(User).filter_by(username="emp").one()
    forged = jwt.encode({"sub": str(user.id)}, "some-other-secret", algorithm=settings.jwt_algorithm)
    assert client.get("/api/auth/me", headers=auth_header(forged)).status_code == 401


def test_deactivated_user_loses_access_immediately(client, db_session):
    token = login(client).json()["access_token"]
    assert client.get("/api/auth/me", headers=auth_header(token)).status_code == 200
    user = db_session.query(User).filter_by(username="emp").one()
    user.is_active = False
    db_session.commit()
    assert client.get("/api/auth/me", headers=auth_header(token)).status_code == 401


def test_role_change_applies_immediately(client, db_session):
    token = login(client).json()["access_token"]
    user = db_session.query(User).filter_by(username="emp").one()
    user.role = "admin"
    db_session.commit()
    r = client.get("/api/auth/me", headers=auth_header(token))
    assert r.json()["role"] == "admin"


# ---- role guard ----
def test_require_roles(db_session):
    mini = FastAPI()

    @mini.get("/admin-only")
    def admin_only(user: User = Depends(require_roles("admin"))):
        return {"ok": True}

    def override():
        yield db_session

    mini.dependency_overrides[get_db] = override
    c = TestClient(mini)

    emp = db_session.query(User).filter_by(username="emp").one()
    boss = db_session.query(User).filter_by(username="boss").one()

    assert c.get("/admin-only", headers=auth_header(create_access_token(emp.id))).status_code == 403
    assert c.get("/admin-only", headers=auth_header(create_access_token(boss.id))).status_code == 200
    assert c.get("/admin-only").status_code == 401