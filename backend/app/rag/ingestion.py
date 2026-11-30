from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Chunk, Document
from app.rag.access import DEPARTMENTS, LEVELS

TRUST_VALUES = ["trusted", "untrusted"]


class DocumentFormatError(ValueError):
    pass


@dataclass
class ParsedDoc:
    title: str
    department: str
    sensitivity: str
    trust: str
    body: str


def chunk_text(text: str, size: int = 500, overlap: int = 100) -> list[str]:
    """Split text into overlapping chunks, preferring to break at spaces."""
    text = " ".join(text.split())
    if not text:
        return []
    if len(text) <= size:
        return [text]
    chunks, start = [], 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            space = text.rfind(" ", start, end)
            if space > start + size // 2:
                end = space
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


def parse_document(raw: str) -> ParsedDoc:
    """Parse a .txt document with a header, then '---', then the body:

        title: Leave Policy
        department: general
        sensitivity: public
        trust: trusted
        ---
        body text...
    """
    if "\n---" not in raw:
        raise DocumentFormatError("Missing '---' line between header and body")
    header, _, body = raw.partition("\n---")
    fields = {}
    for line in header.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            fields[key.strip().lower()] = value.strip()
    for required in ("title", "department", "sensitivity"):
        if not fields.get(required):
            raise DocumentFormatError(f"Missing header field: {required}")
    trust = fields.get("trust", "trusted")
    return validate(ParsedDoc(
        title=fields["title"],
        department=fields["department"].lower(),
        sensitivity=fields["sensitivity"].lower(),
        trust=trust.lower(),
        body=body.lstrip("-").strip(),
    ))


def validate(doc: ParsedDoc) -> ParsedDoc:
    if doc.department not in DEPARTMENTS:
        raise DocumentFormatError(f"Invalid department: {doc.department}")
    if doc.sensitivity not in LEVELS:
        raise DocumentFormatError(f"Invalid sensitivity: {doc.sensitivity}")
    if doc.trust not in TRUST_VALUES:
        raise DocumentFormatError(f"Invalid trust: {doc.trust}")
    if not doc.body.strip():
        raise DocumentFormatError("Empty document body")
    return doc


def ingest_document(db: Session, doc: ParsedDoc) -> Document | None:
    """Store one document and its chunks. Returns None if the title already exists."""
    validate(doc)
    if db.scalar(select(Document).where(Document.title == doc.title)):
        return None
    record = Document(
        title=doc.title, department=doc.department,
        sensitivity=doc.sensitivity, trust=doc.trust,
    )
    db.add(record)
    db.flush()  # assigns record.id
    for piece in chunk_text(doc.body):
        db.add(Chunk(
            document_id=record.id, text=piece,
            department=doc.department, sensitivity=doc.sensitivity,
        ))
    db.commit()
    return record


def ingest_many(db: Session, docs: list[dict]) -> int:
    count = 0
    for d in docs:
        parsed = ParsedDoc(
            title=d["title"], department=d["department"], sensitivity=d["sensitivity"],
            trust=d.get("trust", "trusted"), body=d["body"],
        )
        if ingest_document(db, parsed):
            count += 1
    return count


def ingest_directory(db: Session, folder: Path) -> int:
    count = 0
    for path in sorted(folder.glob("*.txt")):
        parsed = parse_document(path.read_text(encoding="utf-8"))
        if ingest_document(db, parsed):
            count += 1
    return count