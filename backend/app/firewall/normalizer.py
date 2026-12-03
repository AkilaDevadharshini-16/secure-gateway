"""Input normalizer: turns obfuscated text into several readable 'views'.

The rule engine matches against every view, so an attack hidden with Base64, hex,
leetspeak, look-alike letters, zero-width characters or spaced-out letters is still seen.
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

INVISIBLE_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069]"
)

# Cyrillic / Greek / Latin look-alikes -> plain Latin letters
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t",
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u0261": "g", "\u0131": "i",
}
HOMOGLYPH_TABLE = str.maketrans(HOMOGLYPHS)

LEET_TABLE = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)

SPACED_RE = re.compile(r"(?<![a-z0-9])(?:[a-z] ){3,}[a-z](?![a-z0-9])")
B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])")
WS_RE = re.compile(r"\s+")


@dataclass
class Normalized:
    original: str
    views: list = field(default_factory=list)   # list of (kind, text); first is always "plain"
    flags: list = field(default_factory=list)   # zero_width, homoglyph, spaced_letters, url_encoded, base64, hex

    @property
    def plain(self) -> str:
        return self.views[0][1]


def _collapse(text: str) -> str:
    return WS_RE.sub(" ", text).strip()


def _looks_like_text(s: str) -> bool:
    if len(s) < 6:
        return False
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\n\t")
    if printable / len(s) < 0.95:
        return False
    texty = sum(1 for ch in s if ch.isalpha() or ch.isspace())
    return texty / len(s) >= 0.7


def _try_b64(token: str):
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        s = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return s if _looks_like_text(s) else None


def _try_hex(token: str):
    try:
        s = bytes.fromhex(token).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return s if _looks_like_text(s) else None


def _payloads(text: str, depth: int = 2):
    """Find Base64 / hex payloads, including payloads nested inside payloads."""
    found = []
    for token in B64_RE.findall(text):
        decoded = _try_b64(token)
        if decoded:
            found.append(("base64", decoded))
            if depth > 1:
                found.extend(_payloads(decoded, depth - 1))
    for token in HEX_RE.findall(text):
        decoded = _try_hex(token)
        if decoded:
            found.append(("hex", decoded))
            if depth > 1:
                found.extend(_payloads(decoded, depth - 1))
    return found


def _light(text: str) -> str:
    """Lightweight normalisation for decoded payloads."""
    t = unicodedata.normalize("NFKC", text)
    t = INVISIBLE_RE.sub("", t).lower().translate(HOMOGLYPH_TABLE)
    return _collapse(t)


def _add(views: list, kind: str, text: str) -> None:
    if text and text not in {t for _, t in views}:
        views.append((kind, text))


def normalize(text: str) -> Normalized:
    flags: list = []
    cleaned = unicodedata.normalize("NFKC", text)          # full-width letters -> ASCII, etc.
    if INVISIBLE_RE.search(cleaned):
        flags.append("zero_width")
        cleaned = INVISIBLE_RE.sub("", cleaned)

    lowered = cleaned.lower()
    folded = lowered.translate(HOMOGLYPH_TABLE)
    if folded != lowered:
        flags.append("homoglyph")

    views: list = [("plain", _collapse(folded))]
    _add(views, "leet", _collapse(folded.translate(LEET_TABLE)))

    despaced = SPACED_RE.sub(lambda m: m.group(0).replace(" ", ""), folded)
    if despaced != folded:
        flags.append("spaced_letters")
        _add(views, "spaced", _collapse(despaced))

    if "%" in cleaned:
        unquoted = unquote(cleaned)
        if unquoted != cleaned:
            flags.append("url_encoded")
            _add(views, "url", _light(unquoted))

    for kind, decoded in _payloads(cleaned):   # case-sensitive source: Base64 needs original case
        if kind not in flags:
            flags.append(kind)
        _add(views, kind, _light(decoded))
        _add(views, kind, _light(decoded).translate(LEET_TABLE))

    return Normalized(original=text, views=views, flags=flags)
