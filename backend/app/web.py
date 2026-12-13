"""Serve the built React UI from FastAPI, and add browser security headers.

Development: run Vite (npm run dev) and the API separately; Vite proxies /api to the API.
Production-style: `npm run build` in frontend/, then start only the API; it serves frontend/dist at "/".
"""
import mimetypes
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

# Python reads file types from the Windows registry, where .js is sometimes "text/plain". Browsers refuse to run
# a module script served as text/plain and show a blank page, so pin the types the UI needs.
for _ext, _type in ((".js", "text/javascript"), (".mjs", "text/javascript"), (".css", "text/css"),
                    (".svg", "image/svg+xml"), (".json", "application/json"), (".map", "application/json")):
    mimetypes.add_type(_type, _ext)

UI_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist"

# Own scripts only (no inline script, no eval). Inline *styles* are allowed because the chart library sets style attributes.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

# Swagger UI loads scripts from a CDN and uses inline code, so the strict policy must not be applied to it.
NO_CSP_PREFIXES = ("/docs", "/redoc", "/openapi.json")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """nosniff, no referrer, no framing, no caching of API answers, and a strict CSP for the UI.

    Escape hatch: set the environment variable GATEWAY_CSP=off if a strict policy ever blanks the page
    (look for 'Refused to ...' in the browser console), then tell whoever maintains the project.
    """

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("X-Frame-Options", "DENY")
        path = request.url.path
        if path.startswith("/api/"):
            headers["Cache-Control"] = "no-store"
        elif not path.startswith(NO_CSP_PREFIXES) and os.environ.get("GATEWAY_CSP", "").lower() != "off":
            headers.setdefault("Content-Security-Policy", CSP)
        return response


def mount_ui(app: FastAPI, directory: Path = UI_DIR) -> bool:
    """Serve the built UI at '/'. Call it LAST, after every API route, because a mount at '/' matches everything."""
    if directory.is_dir() and (directory / "index.html").is_file():
        app.mount("/", StaticFiles(directory=directory, html=True), name="ui")
        return True
    return False
