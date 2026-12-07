"""Indirect-injection scanner: treats retrieved text as UNTRUSTED and cuts out poisoned sentences."""
import re
from dataclasses import dataclass, replace

from app.firewall.config import get_config, use_config
from app.firewall.policy import DOC_QUARANTINE_TRUSTED, DOC_QUARANTINE_UNTRUSTED
from app.firewall.rules import scan

SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


@dataclass
class Quarantined:
    sentence: str
    score: int
    rule_ids: list


def scan_document_text(text: str, trusted: bool):
    """Return (clean_text, quarantined). Only the poisoned sentences are removed."""
    threshold = DOC_QUARANTINE_TRUSTED if trusted else DOC_QUARANTINE_UNTRUSTED
    kept, removed = [], []
    for sentence in SENT_SPLIT.split(text):
        sentence = sentence.strip()
        if not sentence:
            continue
        result = scan(sentence, source="document")
        if result.score >= threshold:
            removed.append(Quarantined(sentence, result.score, [m.rule_id for m in result.matches]))
        else:
            kept.append(sentence)

    # Second pass over what is left: catches an instruction split across sentences. Rules only: the
    # semantic model was trained on short sentences and is unreliable on a whole chunk.
    if kept:
        with use_config(replace(get_config(), semantic=False)):
            whole = scan(" ".join(kept), source="document")
        if whole.score >= threshold:
            removed.append(Quarantined("[entire remaining chunk]", whole.score,
                                       [m.rule_id for m in whole.matches]))
            kept = []
    return " ".join(kept), removed
