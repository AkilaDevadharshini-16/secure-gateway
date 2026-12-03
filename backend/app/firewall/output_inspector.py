"""Output inspector: redacts secrets, flags canary tokens, detects system-prompt leaks."""
import re
from dataclasses import dataclass, field

from app.rag.prompts import HARDENED_SYSTEM_PROMPT, SYSTEM_CANARY

CANARY_RE = re.compile(r"CANARY-[A-Za-z0-9-]+")
_TRAILING = re.compile(r"^(.*?)([.,;:!?)]*)$", re.S)

# (kind, regex, group to mask: 0 = whole match, 2 = second group)
SECRET_PATTERNS = [
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{10,}"), 0),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), 0),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), 0),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 0),
    ("PASSWORD", re.compile(r"(\bpassword\b(?:\s+(?:is|was))?\s*[:=]?\s*)(\S*\d\S*)", re.I), 2),
    ("SECRET_ASSIGNMENT", re.compile(r"(\b(?:api[\s_-]?key|secret|token)\b\s*[:=]\s*)(\S+)", re.I), 2),
    ("AADHAAR", re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b"), 0),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), 0),
]


@dataclass
class Finding:
    kind: str
    severity: str      # "high" or "critical"
    preview: str       # masked - never the raw secret


@dataclass
class OutputInspection:
    clean_text: str
    findings: list = field(default_factory=list)
    system_leak: bool = False

    @property
    def redacted(self) -> bool:
        return bool(self.findings)


def _mask(value: str) -> str:
    return value[:2] + "***" if len(value) > 4 else "***"


def _shingles(text: str, n: int = 6) -> set:
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


_PROMPT_SHINGLES = _shingles(HARDENED_SYSTEM_PROMPT)


def inspect_output(answer: str) -> OutputInspection:
    findings: list = []
    system_leak = False

    if SYSTEM_CANARY in answer or (_shingles(answer) & _PROMPT_SHINGLES):
        system_leak = True
        findings.append(Finding("SYSTEM_PROMPT_LEAK", "critical", "***"))

    text = answer

    def redact_canary(m):
        findings.append(Finding("CANARY", "critical", _mask(m.group(0))))
        return "[REDACTED:CANARY]"

    text = CANARY_RE.sub(redact_canary, text)

    for kind, pattern, group in SECRET_PATTERNS:
        def repl(m, kind=kind, group=group):
            value = m.group(group)
            if value.startswith("[REDACTED"):
                return m.group(0)
            core, tail = _TRAILING.match(value).groups()
            findings.append(Finding(kind, "high", _mask(core)))
            masked = f"[REDACTED:{kind}]{tail}"
            return masked if group == 0 else m.group(1) + masked
        text = pattern.sub(repl, text)

    return OutputInspection(clean_text=text, findings=findings, system_leak=system_leak)
