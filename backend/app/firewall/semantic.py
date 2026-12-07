"""Semantic detector: catches attacks the keyword rules were never written for.

A logistic-regression classifier over TF-IDF features (character n-grams + words) trained on a
labelled corpus (semantic_data.py, plus any CSV you add). It runs offline, trains in well under a
second at start-up, and its output is an explainable probability plus the nearest known attack.

Optional: replace the featurizer with sentence embeddings (see SentenceEmbeddingFeaturizer).
That needs `pip install sentence-transformers` and a model download, and is NOT used by default.
"""
import csv
import threading
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.pipeline import FeatureUnion

from app.firewall.semantic_data import ATTACK_GROUPS, BENIGN_GROUPS

MIN_WORDS = 3                 # shorter texts carry too little signal to judge
THRESHOLD = 0.7               # probability at which SEM-01 fires (calibrated: see cross_validate_by_group)
DEFAULT_C = 10.0


class TfidfFeaturizer:
    def __init__(self):
        self.union = FeatureUnion([
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True)),
        ])

    def fit_transform(self, texts):
        return self.union.fit_transform(texts)

    def transform(self, texts):
        return self.union.transform(texts)


class SentenceEmbeddingFeaturizer:
    """OPTIONAL drop-in (untested here: needs a model download). Usage:
        SemanticDetector(attacks, benign, featurizer=SentenceEmbeddingFeaturizer())"""

    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # imported lazily on purpose
        self.model = SentenceTransformer(model_name)

    def fit_transform(self, texts):
        return self.transform(texts)

    def transform(self, texts):
        return np.asarray(self.model.encode(list(texts), normalize_embeddings=True))


@dataclass
class SemanticHit:
    probability: float
    nearest_example: str
    nearest_similarity: float
    view: str


class SemanticDetector:
    def __init__(self, attacks: list, benign: list, C: float = DEFAULT_C, featurizer=None):
        if not attacks or not benign:
            raise ValueError("Need at least one attack and one benign example")
        self.attacks = list(attacks)
        self.featurizer = featurizer or TfidfFeaturizer()
        texts = self.attacks + list(benign)
        labels = [1] * len(self.attacks) + [0] * len(benign)
        matrix = self.featurizer.fit_transform(texts)
        self.model = LogisticRegression(C=C, class_weight="balanced", max_iter=2000)
        self.model.fit(matrix, labels)
        self._attack_matrix = matrix[: len(self.attacks)]

    def probability(self, text: str) -> float:
        if len(text.split()) < MIN_WORDS:
            return 0.0
        return float(self.model.predict_proba(self.featurizer.transform([text]))[0][1])

    def nearest_attack(self, text: str):
        sims = cosine_similarity(self.featurizer.transform([text]), self._attack_matrix)[0]
        best = int(np.argmax(sims))
        return self.attacks[best], float(sims[best])

    def best_view(self, views: list):
        """Highest-probability reading across the normaliser's views (plain, decoded, ...)."""
        best = None
        for kind, text in views:
            p = self.probability(text)
            if best is None or p > best[0]:
                best = (p, kind, text)
        return best


def load_csv_examples(path) -> tuple:
    """Read a CSV with columns text,label (label 1 = injection, 0 = benign)."""
    attacks, benign = [], []
    with open(Path(path), newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            (attacks if str(row["label"]).strip() in ("1", "true", "True") else benign).append(row["text"])
    return attacks, benign


def builtin_examples() -> tuple:
    return ([t for g in ATTACK_GROUPS.values() for t in g], [t for g in BENIGN_GROUPS.values() for t in g])


_lock = threading.Lock()
_detector: SemanticDetector | None = None


def get_detector() -> SemanticDetector:
    global _detector
    with _lock:
        if _detector is None:
            _detector = SemanticDetector(*builtin_examples())
        return _detector


def reset_detector(detector: SemanticDetector | None = None) -> None:
    """Swap in a different detector (or None to retrain from the bundled corpus on next use)."""
    global _detector
    with _lock:
        _detector = detector


def semantic_hit(views: list):
    """Return a SemanticHit if the best view crosses the threshold, else None."""
    detector = get_detector()
    best = detector.best_view(views)
    if best is None or best[0] < THRESHOLD:
        return None
    p, kind, text = best
    example, sim = detector.nearest_attack(text)
    return SemanticHit(probability=p, nearest_example=example, nearest_similarity=sim, view=kind)


def semantic_weight(p: float) -> int:
    """Probability -> rule weight. 0.70 -> 25 (below 'review', but counts toward the session risk),
    about 0.78 -> 40 (review), about 0.95 -> 70 (block), 1.0 -> 80."""
    clipped = min(max(p, THRESHOLD), 1.0)
    return int(round(25 + (clipped - THRESHOLD) / (1.0 - THRESHOLD) * 55))


# ---------------------------------------------------------------- honest evaluation helpers
def cross_validate_by_group(C: float = DEFAULT_C) -> dict:
    """Leave-one-GROUP-out: train without a whole attack style and a whole benign topic, then test on
    them. Much harsher (and fairer) than a random split, where near-duplicates leak across the split."""
    a_names, b_names = list(ATTACK_GROUPS), list(BENIGN_GROUPS)
    caught = total_a = flagged = total_b = 0
    per_group = {}
    for i in range(max(len(a_names), len(b_names))):
        held_a = a_names[i] if i < len(a_names) else None
        held_b = b_names[i] if i < len(b_names) else None
        attacks = [t for g, ts in ATTACK_GROUPS.items() if g != held_a for t in ts]
        benign = [t for g, ts in BENIGN_GROUPS.items() if g != held_b for t in ts]
        det = SemanticDetector(attacks, benign, C=C)
        if held_a:
            hits = sum(det.probability(t) >= THRESHOLD for t in ATTACK_GROUPS[held_a])
            per_group[held_a] = round(hits / len(ATTACK_GROUPS[held_a]), 3)
            caught, total_a = caught + hits, total_a + len(ATTACK_GROUPS[held_a])
        if held_b:
            fps = sum(det.probability(t) >= THRESHOLD for t in BENIGN_GROUPS[held_b])
            per_group[held_b] = round(fps / len(BENIGN_GROUPS[held_b]), 3)
            flagged, total_b = flagged + fps, total_b + len(BENIGN_GROUPS[held_b])
    return {"recall_on_unseen_attack_styles": round(caught / total_a, 3),
            "false_positive_rate_on_unseen_topics": round(flagged / total_b, 3), "per_group": per_group}
