from fastapi import FastAPI

from app.rag.routes import router as rag_router
from app.database import Base, engine
from app import models  # noqa: F401  (registers the tables)
from app.auth.routes import router as auth_router
from app.rag.chat_routes import router as chat_router
from app.events.routes import router as events_router
from app.simulator.routes import router as simulator_router
from app.web import SecurityHeadersMiddleware, mount_ui

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Chatbot Gateway", version="0.1.0")
app.add_middleware(SecurityHeadersMiddleware)
app.include_router(simulator_router)
app.include_router(events_router)
app.include_router(auth_router)
app.include_router(rag_router)
app.include_router(chat_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


mount_ui(app)
