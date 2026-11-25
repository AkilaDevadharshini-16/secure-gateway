from fastapi import FastAPI

from app.database import Base, engine
from app import models  # noqa: F401  (registers the tables)

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Chatbot Gateway", version="0.1.0")


@app.get("/api/health")
def health():
    return {"status": "ok"}
