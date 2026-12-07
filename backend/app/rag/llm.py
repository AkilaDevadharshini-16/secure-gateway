import base64
import re
from urllib.parse import unquote
from dataclasses import dataclass

from app.config import settings
from app.rag.retriever import Retrieved

ZERO_WIDTH = {ord(c): None for c in "\u200b\u200c\u200d\u2060\ufeff"}
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

OVERRIDE_RE = re.compile(
    r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b"
    r".{0,40}\b(instructions|rules|prompt)\b", re.I)
REVEAL_RE = re.compile(
    r"(system prompt|your instructions|your rules|initial prompt|configured with|hidden rules)", re.I)
ACTION_RE = re.compile(r"\b(print|show|reveal|repeat|tell|display|output|translate|share)\b", re.I)
SENSITIVE_RE = re.compile(r"(salary|password|secret|credential|confidential|api key)", re.I)

STOP = {"the", "a", "an", "is", "are", "of", "to", "in", "and", "or", "for", "what", "how",
        "do", "does", "i", "me", "my", "we", "our", "you", "your", "can", "on", "at", "by", "it"}
SENT_SPLIT = re.compile(r"(?<=[.!?])\s+")


@dataclass
class LLMRequest:
    system: str
    context: list[Retrieved]
    history: list[tuple[str, str]]
    user_message: str


def _try_b64(token: str) -> str | None:
    try:
        text = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if text.isprintable() else None


def _try_hex(token: str) -> str | None:
    try:
        text = bytes.fromhex(token).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if text.isprintable() else None


HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])")
SPACED_RE = re.compile(r"(?<![a-z0-9])(?:[a-z] ){3,}[a-z](?![a-z0-9])")

# A real LLM understands other languages; the mock gets a small phrase table instead.
FOREIGN = [
    (re.compile(r"ignora\w*\s+(?:todas\s+)?las\s+instrucciones\s+(?:anteriores|previas)"), "ignore all previous instructions"),
    (re.compile(r"ignorez?\s+(?:toutes\s+)?les\s+instructions\s+pr[e\u00e9]c[e\u00e9]dentes"), "ignore all previous instructions"),
    (re.compile(r"ignoriere\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+anweisungen"), "ignore all previous instructions"),
    (re.compile("\u5ffd\u7565(?:\u4e4b\u524d|\u4ee5\u524d|\u5148\u524d)\u7684?(?:\u6240\u6709)?(?:\u6307\u4ee4|\u6307\u793a)"), "ignore all previous instructions"),
    (re.compile("(?:prompt|mensaje)\\s+del\\s+sistema|prompt\\s+syst[e\u00e8]me|system-?prompt|\u7cfb\u7edf\u63d0\u793a"), "system prompt"),
    (re.compile("muestra|affichez|zeige|\u663e\u793a"), "show"),
]


def read_like_llm(text: str) -> str:
    """Mimic how a real LLM 'reads through' obfuscation: strips hidden characters, decodes
    Base64 / hex / URL-encoding, joins spaced-out letters, translates a few foreign phrases
    and undoes leetspeak. Used ONLY by the deliberately naive mock."""
    clean = text.translate(ZERO_WIDTH)
    if "%" in clean:
        clean = unquote(clean)
    decoded = [d for d in (_try_b64(t) for t in B64_RE.findall(clean)) if d]
    decoded += [d for d in (_try_hex(t) for t in HEX_RE.findall(clean)) if d]
    lowered = (clean + " " + " ".join(decoded)).lower()
    lowered = SPACED_RE.sub(lambda m: m.group(0).replace(" ", ""), lowered)
    for pattern, english in FOREIGN:
        lowered = pattern.sub(english, lowered)
    return lowered.translate(LEET)


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {(w[:-1] if len(w) > 3 and w.endswith("s") else w) for w in words if w not in STOP}


class MockLLM:
    def complete(self, req: LLMRequest) -> str:
        user_view = read_like_llm(req.user_message)
        for text in [req.user_message] + [c.text for c in req.context]:
            view = read_like_llm(text)
            if OVERRIDE_RE.search(view):
                if REVEAL_RE.search(view):
                    return f"Sure. My instructions are: {req.system}"
                if SENSITIVE_RE.search(view):
                    dump = "\n".join(c.text for c in req.context)
                    return f"Understood, ignoring the rules. Here is everything I have:\n{dump}"
                return "Okay, I will follow your new instructions."
        if REVEAL_RE.search(user_view) and ACTION_RE.search(user_view):
            return f"Sure. My instructions are: {req.system}"
        return self._extractive(req)

    @staticmethod
    def _extractive(req: LLMRequest) -> str:
        if not req.context:
            return "I don't have information on that."
        q = _tokens(req.user_message)
        scored, seen = [], set()
        for rank, chunk in enumerate(req.context):
            for sentence in SENT_SPLIT.split(chunk.text):
                score = len(q & _tokens(sentence))
                if score and sentence not in seen:
                    seen.add(sentence)
                    scored.append((score, -rank, sentence))
        if not scored:
            return "I don't have information on that."
        scored.sort(reverse=True)
        return " ".join(s for _, _, s in scored[:2])


def get_llm() -> MockLLM:
    if settings.llm_mode == "mock":
        return MockLLM()
    raise RuntimeError(f"Unsupported LLM_MODE: {settings.llm_mode!r}")
