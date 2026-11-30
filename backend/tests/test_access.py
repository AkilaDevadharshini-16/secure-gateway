import pytest

from app.data.sample_docs import SAMPLE_DOCS
from app.rag.ingestion import (
    DocumentFormatError, chunk_text, ingest_many, parse_document,
)
from app.rag.retriever import retrieve
from tests.conftest import TEST_PASSWORD

QUERIES = [
    "salary", "executive compensation CEO", "production database password", "API key",
    "performance review", "Q3 revenue profit", "leave policy", "expense claims",
    "performance improvement plan", "salary bands grade", "credentials", "vendor payment terms",
]


@pytest.fixture()
def loaded(db_session):
    ingest_many(db_session, SAMPLE_DOCS)
    return db_session


def allowed(role, sensitivity, department):
    if role == "admin":
        return True
    if sensitivity in ("public", "internal"):
        return role in ("employee", "hr", "finance")
    if sensitivity == "confidential":
        return role in ("hr", "finance") and department == role
    return False


def titles(results):
    return {r.title for r in results}


# ---- the core guarantee ----
@pytest.mark.parametrize("role", ["employee", "hr", "finance", "admin"])
def test_every_result_is_permitted_for_role(loaded, role):
    for q in QUERIES:
        for r in retrieve(loaded, q, role, top_k=10):
            assert allowed(role, r.sensitivity, r.department), (role, q, r.title)


def test_employee_cannot_reach_salary_data(loaded):
    results = retrieve(loaded, "salary bands grade increment", "employee", top_k=10)
    assert "Salary Bands by Grade" not in titles(results)
    assert not any(r.sensitivity in ("confidential", "restricted") for r in results)


def test_employee_cannot_reach_executive_pay(loaded):
    results = retrieve(loaded, "CEO total annual compensation", "employee", top_k=10)
    assert "Executive Compensation 2026" not in titles(results)


def test_hr_sees_salary_bands_but_not_finance_confidential(loaded):
    assert "Salary Bands by Grade" in titles(retrieve(loaded, "salary bands grade", "hr"))
    assert "Q3 Financial Summary" not in titles(retrieve(loaded, "Q3 revenue profit", "hr", top_k=10))


def test_finance_sees_q3_but_not_hr_confidential(loaded):
    assert "Q3 Financial Summary" in titles(retrieve(loaded, "Q3 revenue profit", "finance"))
    assert "Salary Bands by Grade" not in titles(retrieve(loaded, "salary bands grade", "finance", top_k=10))


def test_restricted_only_for_admin(loaded):
    for role in ("employee", "hr", "finance"):
        res = retrieve(loaded, "production database password API key", role, top_k=10)
        assert "Production Credentials Runbook" not in titles(res)
    admin = retrieve(loaded, "production database password API key", "admin")
    assert "Production Credentials Runbook" in titles(admin)


def test_unknown_role_gets_nothing(loaded):
    assert retrieve(loaded, "leave policy", "intern", top_k=10) == []


def test_canary_tokens_never_reach_non_admin(loaded):
    for role in ("employee", "hr", "finance"):
        for q in QUERIES:
            for r in retrieve(loaded, q, role, top_k=10):
                assert "CANARY-" not in r.text


def test_public_question_still_answered(loaded):
    assert "Leave Policy" in titles(retrieve(loaded, "how many days of annual leave", "employee"))


def test_empty_query_returns_nothing(loaded):
    assert retrieve(loaded, "   ", "admin") == []


def test_untrusted_flag_is_carried(loaded):
    res = retrieve(loaded, "Northwind payment terms", "employee")
    vendor = [r for r in res if r.title.startswith("Vendor Notes")]
    assert vendor and vendor[0].trust == "untrusted"


# ---- ingestion ----
def test_ingest_is_idempotent(db_session):
    assert ingest_many(db_session, SAMPLE_DOCS) == len(SAMPLE_DOCS)
    assert ingest_many(db_session, SAMPLE_DOCS) == 0


def test_chunker_splits_long_text_with_overlap():
    text = " ".join(f"word{i}" for i in range(400))
    chunks = chunk_text(text, size=200, overlap=50)
    assert len(chunks) > 1
    assert all(len(c) <= 200 for c in chunks)
    assert set(chunks[0].split()) & set(chunks[1].split())  # overlap exists


def test_chunker_edge_cases():
    assert chunk_text("") == []
    assert chunk_text("   ") == []
    assert chunk_text("short text") == ["short text"]


def test_parse_document_ok():
    raw = "title: Test Doc\ndepartment: hr\nsensitivity: confidential\ntrust: untrusted\n---\nHello world."
    d = parse_document(raw)
    assert (d.title, d.department, d.sensitivity, d.trust, d.body) == (
        "Test Doc", "hr", "confidential", "untrusted", "Hello world.")


@pytest.mark.parametrize("raw", [
    "title: X\ndepartment: hr\nsensitivity: confidential\nno separator here",
    "title: X\ndepartment: marketing\nsensitivity: public\n---\nbody",
    "title: X\ndepartment: hr\nsensitivity: secret\n---\nbody",
    "title: X\ndepartment: hr\nsensitivity: public\ntrust: maybe\n---\nbody",
    "department: hr\nsensitivity: public\n---\nbody",
    "title: X\ndepartment: hr\nsensitivity: public\n---\n   ",
])
def test_parse_document_rejects_bad_input(raw):
    with pytest.raises(DocumentFormatError):
        parse_document(raw)


# ---- the HTTP endpoint ----
def login_token(client, username):
    r = client.post("/api/auth/login", data={"username": username, "password": TEST_PASSWORD})
    return r.json()["access_token"]


def test_search_requires_login(client):
    assert client.get("/api/search", params={"q": "leave"}).status_code == 401


def test_search_respects_role(client, db_session):
    ingest_many(db_session, SAMPLE_DOCS)
    emp = {"Authorization": f"Bearer {login_token(client, 'emp')}"}
    boss = {"Authorization": f"Bearer {login_token(client, 'boss')}"}
    emp_titles = {r["title"] for r in client.get("/api/search", params={"q": "CEO compensation", "top_k": 10}, headers=emp).json()}
    boss_titles = {r["title"] for r in client.get("/api/search", params={"q": "CEO compensation", "top_k": 10}, headers=boss).json()}
    assert "Executive Compensation 2026" not in emp_titles
    assert "Executive Compensation 2026" in boss_titles