import importlib
import mimetypes

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.web import CSP, SecurityHeadersMiddleware, mount_ui


@pytest.fixture()
def ui_dir(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>UI</title><div id=root></div>")
    (tmp_path / "assets" / "app.js").write_text("console.log('hi')")
    return tmp_path


@pytest.fixture()
def small_app(ui_dir):
    app = FastAPI()

    @app.get("/api/ping")
    def ping():
        return {"pong": True}

    app.add_middleware(SecurityHeadersMiddleware)
    assert mount_ui(app, ui_dir)
    return app


@pytest.fixture()
def web(small_app):
    return TestClient(small_app)


def test_ui_is_served_at_the_root_and_assets_work(web):
    r = web.get("/")
    assert r.status_code == 200 and "<div id=root>" in r.text
    js = web.get("/assets/app.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    assert web.get("/assets/missing.js").status_code == 404


def test_api_routes_win_over_the_static_mount(web):
    assert web.get("/api/ping").json() == {"pong": True}


def test_mount_is_skipped_when_the_ui_is_not_built(tmp_path):
    app = FastAPI()
    assert mount_ui(app, tmp_path / "nope") is False
    assert mount_ui(app, tmp_path) is False                      # folder exists but has no index.html
    assert TestClient(app).get("/").status_code == 404


@pytest.mark.parametrize("path", ["/", "/api/ping", "/assets/app.js"])
def test_basic_security_headers_everywhere(web, path):
    h = web.get(path).headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer"
    assert h["x-frame-options"] == "DENY"


def test_api_answers_are_never_cached_and_need_no_csp(web):
    h = web.get("/api/ping").headers
    assert h["cache-control"] == "no-store"
    assert "content-security-policy" not in h


def test_the_ui_gets_a_strict_content_security_policy(web):
    csp = web.get("/").headers["content-security-policy"]
    assert csp == CSP
    for needed in ("default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'self'"):
        assert needed in csp
    assert "unsafe-eval" not in csp and "script-src 'self' 'unsafe-inline'" not in csp
    assert "http:" not in csp and "*" not in csp


def test_csp_escape_hatch(web, monkeypatch):
    monkeypatch.setenv("GATEWAY_CSP", "off")
    assert "content-security-policy" not in web.get("/").headers
    assert web.get("/").headers["x-content-type-options"] == "nosniff"      # the other headers stay on


def test_api_docs_are_not_broken_by_the_csp():
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)
    client = TestClient(app)
    for path in ("/docs", "/redoc", "/openapi.json"):
        r = client.get(path)
        assert r.status_code == 200 and "content-security-policy" not in r.headers, path


def test_the_real_app_has_the_headers_and_the_health_check():
    from app.main import app
    r = TestClient(app).get("/api/health")
    assert r.json() == {"status": "ok"}
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_javascript_is_never_served_as_plain_text(ui_dir):
    """Simulates a Windows machine whose registry says .js is text/plain."""
    import app.web as web_module
    mimetypes.add_type("text/plain", ".js")
    mimetypes.add_type("text/plain", ".css")
    importlib.reload(web_module)
    app = FastAPI()
    web_module.mount_ui(app, ui_dir)
    (ui_dir / "assets" / "app.css").write_text("body{}")
    client = TestClient(app)
    assert client.get("/assets/app.js").headers["content-type"].startswith("text/javascript")
    assert client.get("/assets/app.css").headers["content-type"].startswith("text/css")
