from fastapi import FastAPI

from app.database import Base, engine
from app import models  # noqa: F401  (registers the tables)
from app.auth.routes import router as auth_router

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Chatbot Gateway", version="0.1.0")
app.include_router(auth_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}