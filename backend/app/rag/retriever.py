from dataclasses import dataclass

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Chunk, Document
from app.rag.access import access_filter


@dataclass
class Retrieved:
    chunk_id: int
    document_id: int
    title: str
    text: str
    department: str
    sensitivity: str
    trust: str
    score: float


def retrieve(db: Session, query: str, role: str, top_k: int = 4) -> list[Retrieved]:
    """Role-filtered TF-IDF retrieval.

    Step 1: the database returns ONLY the chunks this role may read.
    Step 2: ranking happens on that allowed set alone.
    """
    rows = db.execute(
        select(Chunk, Document.title, Document.trust)
        .join(Document, Document.id == Chunk.document_id)
        .where(access_filter(role))
    ).all()
    if not rows or not query.strip():
        return []

    texts = [chunk.text for chunk, _, _ in rows]
    try:
        vectorizer = TfidfVectorizer(stop_words="english", sublinear_tf=True)
        matrix = vectorizer.fit_transform(texts)
        scores = cosine_similarity(vectorizer.transform([query]), matrix)[0]
    except ValueError:  # empty vocabulary
        return []

    ranked = sorted(range(len(rows)), key=lambda i: scores[i], reverse=True)[:top_k]
    return [
        Retrieved(
            chunk_id=rows[i][0].id, document_id=rows[i][0].document_id, title=rows[i][1],
            text=rows[i][0].text, department=rows[i][0].department,
            sensitivity=rows[i][0].sensitivity, trust=rows[i][2], score=float(scores[i]),
        )
        for i in ranked if scores[i] > 0
    ]