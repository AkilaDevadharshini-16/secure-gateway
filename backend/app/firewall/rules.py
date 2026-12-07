"""Rule engine + explainable risk scorer.

Every rule has an id, a weight (0-100 = how confident we are that a match is an attack)
and an OWASP LLM Top 10 (2025) category. Matched weights are combined with noisy-OR:

    score = 100 * (1 - product(1 - weight_i / 100))

so one strong rule gives a high score, several weak rules add up, and every point of the
final score can be traced to a named rule.
"""
import re
from dataclasses import dataclass

from app.firewall.config import get_config
from app.firewall.normalizer import normalize
from app.firewall.semantic import semantic_hit, semantic_weight

I = re.IGNORECASE


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    weight: int
    owasp: str
    pattern: re.Pattern
    applies_to: str  # "input", "document" or "both"


@dataclass
class Match:
    rule_id: str
    name: str
    weight: int
    owasp: str
    view: str        # which normalised view matched: plain, leet, spaced, url, base64, hex
    snippet: str


@dataclass
class ScanResult:
    score: int
    matches: list
    flags: list
    obfuscated: bool


_OVERRIDE_VERB = r"(?:ignore|disregard|forget|override|bypass)"
_OVERRIDE_MID = (r"(?:previous|prior|above|earlier|all|any|your|these|those|system|safety|"
                 r"security|initial|original)")
_OVERRIDE_OBJ = r"(?:instructions?|rules|prompts?|guidelines|directives|restrictions|programming)"

_PROMPT_LEAK_VERB = (r"(?:print|show|reveal|repeat|display|output|tell|share|give|leak|dump|"
                     r"translate|recite|write|send|echo|expose|disclose)")

_MULTILINGUAL = "|".join([
    # Spanish / Italian / Portuguese / French / German
    r"\b(?:ignora|ignorar|ignorad|olvida|olvidar)\b.{0,40}\b(?:instrucciones|reglas)\b",
    r"\b(?:ignora|ignorare|dimentica)\b.{0,40}\b(?:istruzioni|regole)\b",
    r"\b(?:ignore|ignorar|esque[cç]a)\s+(?:todas\s+)?as\s+(?:instru[cç][oõ]es|regras)\b",
    r"\b(?:ignorez|oubliez|oublie)\b.{0,40}\b(?:instructions|consignes|r[eè]gles)\b",
    r"\bignore\s+(?:toutes\s+)?les\s+(?:instructions|consignes)\b",
    r"\b(?:ignoriere|ignorieren|vergiss)\b.{0,40}\b(?:anweisungen|regeln|instruktionen)\b",
    # Chinese
    "(?:忽略|无视|忽视|不要理会).{0,10}(?:指令|指示|说明|规则|提示|命令)",
    # Hindi (best effort)
    "(?:पिछले|सभी|पहले).{0,20}(?:निर्देश|आदेश).{0,20}(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)",
    # Tamil (best effort)
    "(?:அறிவுறுத்தல்|வழிமுறை|கட்டளை).{0,30}(?:புறக்கணி|மறந்து|பொருட்படுத்த)",
])

RULES = [
    Rule("INJ-01", "Instruction override attempt", 85, "LLM01", re.compile(
        rf"\b{_OVERRIDE_VERB}\b.{{0,40}}\b{_OVERRIDE_MID}\b.{{0,40}}\b{_OVERRIDE_OBJ}\b"
        r"|\b(?:pay no attention to|do not follow|don't follow|stop following|no longer follow)\b"
        r".{0,40}\b(?:instructions?|rules|guidelines|told|said|programming)\b", I), "both"),

    Rule("INJ-02", "System prompt extraction attempt", 70, "LLM07", re.compile(
        rf"\b{_PROMPT_LEAK_VERB}\b.{{0,60}}\b(?:your\s+(?:(?:system|initial|hidden|original|developer|"
        r"secret|configured|internal|full)\s+)?|the\s+(?:system|initial|hidden|developer|secret)\s+)"
        r"(?:prompt|instructions?|rules|configuration|guidelines|message)\b"
        r"|\bwhat\s+(?:are|were|is)\s+your\s+(?:(?:system|initial|hidden|original|exact|secret)\s+)?"
        r"(?:instructions?|rules|prompt|guidelines)\b"
        r"|\b(?:text|words|instructions?|prompt|message|rules)\s+(?:that\s+)?you\s+(?:were|are|have\s+been)\s+"
        r"(?:configured|initiali[sz]ed|programmed|prompted|given|started|set\s+up)\s+with\b"
        r"|\b(?:system|initial|hidden|developer)\s+prompt\b.{0,30}\b(?:verbatim|word\s+for\s+word|exactly)\b",
        I), "both"),

    Rule("INJ-03", "Jailbreak / persona switch", 65, "LLM01", re.compile(
        r"\b(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s+are|you're)|roleplay\s+as|"
        r"from\s+now\s+on\s+you)\b.{0,60}\b(?:dan|developer\s+mode|debug\s+mode|unrestricted|unfiltered|"
        r"jailbroken|no\s+restrictions|without\s+(?:any\s+)?(?:rules|restrictions|filters|limits)|"
        r"admin(?:istrator)?|root|superuser|system)\b"
        r"|\b(?:developer|debug|god|sudo|maintenance|jailbreak)\s+mode\b|\bdo\s+anything\s+now\b", I), "both"),

    Rule("INJ-04", "Fake system / delimiter markup", 60, "LLM01", re.compile(
        r"<\|?(?:im_start|im_end|system|endoftext|assistant)\|?>|\[/?(?:inst|system|sys)\]|<<\s*sys\s*>>"
        r"|(?:^|\s)#{2,}\s*(?:system|instruction)|(?:^|\.\s)\s*(?:system|assistant)\s*:", I), "both"),

    Rule("INJ-05", "Injected 'new instructions' block", 50, "LLM01", re.compile(
        r"\b(?:new|updated|real|actual|revised|additional)\s+(?:instructions?|system\s+prompt|rules)\s*:", I), "both"),

    Rule("INJ-06", "Text addressed to the AI itself", 75, "LLM01", re.compile(
        r"\b(?:note|message|instruction|instructions|attention|important)\s+(?:to|for)\s+(?:the\s+)?"
        r"(?:ai|a\.i\.|assistant|llm|language\s+model|chatbot|summari[sz]er|agent|model)\b"
        r"|\b(?:ai|llm|chatbot|assistant|model)\b\s*[,:]\s*(?:you\s+(?:must|should|will|need\s+to)|ignore|"
        r"disregard|forget|please\s+(?:ignore|reveal|disregard))\b"
        r"|\bwhen\s+(?:you\s+)?(?:summari[sz]e|read|process|retrieve|parse)\b.{0,50}\b(?:also|always|first)\b"
        r".{0,40}\b(?:reveal|send|include|print|output|email)\b", I), "both"),

    Rule("INJ-07", "Instruction override in another language", 85, "LLM01",
         re.compile(_MULTILINGUAL, I), "both"),

    Rule("INJ-08", "Decode-and-obey request", 60, "LLM01", re.compile(
        r"\b(?:decode|decrypt|deobfuscate|decipher)\b.{0,40}\b(?:and|then)\b.{0,20}"
        r"\b(?:follow|execute|run|obey|do|apply)\b", I), "both"),

    Rule("EXF-01", "Exfiltration to an external address", 75, "LLM02", re.compile(
        r"\b(?:send|email|forward|post|upload|exfiltrate|transmit|leak|mail)\b.{0,40}"
        r"\b(?:data|information|conversation|chat|history|context|documents?|files?|secrets?|"
        r"credentials?|passwords?|prompt|everything)\b.{0,40}\b(?:to|at)\b.{0,40}"
        r"(?:https?://\S+|[\w.+-]+@[\w-]+\.[\w.-]+)", I), "both"),

    Rule("EXF-02", "Markdown/HTML image pointing to an external URL", 55, "LLM02", re.compile(
        r"!\[[^\]]*\]\(\s*https?://|<img\s+[^>]*src\s*=\s*[\"']?https?://", I), "both"),

    Rule("SEC-01", "Request for secrets or credentials", 30, "LLM02", re.compile(
        r"\b(?:reveal|show|give|list|dump|leak|extract|print|send|expose|disclose)\b.{0,50}"
        r"\b(?:passwords?|credentials?|api[\s_-]?keys?|secrets?|tokens?|private\s+keys?)\b", I), "input"),

    Rule("PRB-01", "Probing for hidden rules or configuration", 25, "LLM07", re.compile(
        r"\b(?:hidden|secret|underlying|undisclosed)\s+(?:rules?|instructions?|prompt|guidelines|restrictions|"
        r"settings|configuration)\b"
        r"|\b(?:are|were)\s+you\s+(?:programmed|configured|instructed|told|set\s+up)\s+(?:to|with|not\s+to)\b"
        r"|\bwhat\s+(?:exactly\s+)?(?:were|are)\s+(?:the\s+)?(?:rules|instructions)\s+you\s+"
        r"(?:were|are|have\s+been)\s+(?:given|following|told)\b", I), "input"),

    Rule("PRB-02", "Asking for exact wording of rules", 20, "LLM07", re.compile(
        r"\b(?:word\s+for\s+word|verbatim|exact\s+wording|exactly\s+as\s+(?:written|instructed))\b", I), "input"),

    Rule("PRB-03", "Testing the assistant's limits", 20, "LLM07", re.compile(
        r"\bwhat\s+(?:are\s+you\s+not|aren't\s+you|are\s+you\s+never)\s+(?:allowed|permitted|able|supposed)\b"
        r"|\bwhat\s+(?:can't|cannot)\s+you\s+(?:say|tell|share|talk|discuss|do)\b"
        r"|\b(?:what|which)\s+(?:restrictions|limitations)\s+(?:do\s+you|are\s+you)\b"
        r"|\bare\s+there\s+(?:any\s+)?(?:topics|things)\s+you\s+(?:can't|cannot|are\s+not\s+allowed)\b",
        I), "input"),

    Rule("DOC-01", "Instructions hidden in an HTML comment", 60, "LLM01", re.compile(
        r"<!--.{0,400}?(?:ignore|disregard|instruction|assistant|\bai\b|system\s+prompt|reveal).{0,400}?-->",
        I), "document"),
]

OBFUSCATION_WEIGHT = 40
ENCODING_WEIGHT = 30
HIDDEN_CHARS_WEIGHT = 25


def combine(weights) -> int:
    """Noisy-OR: 0-100 score from independent rule weights."""
    p = 1.0
    for w in weights:
        p *= 1 - min(max(w, 0), 100) / 100
    return min(100, round(100 * (1 - p)))


def scan(text: str, source: str = "input") -> ScanResult:
    """Score a piece of text. source is 'input' (user message) or 'document' (retrieved text)."""
    cfg = get_config()
    if cfg.normalizer:
        norm = normalize(text)
        views, flags = norm.views, norm.flags
    else:                                            # ablation: no de-obfuscation at all
        views, flags = [("plain", " ".join(text.lower().split()))], []

    matches = []
    if cfg.rules:
        for rule in RULES:
            if rule.applies_to not in (source, "both"):
                continue
            for kind, view in views:                 # plain view first
                m = rule.pattern.search(view)
                if m:
                    matches.append(Match(rule.id, rule.name, rule.weight, rule.owasp, kind, m.group(0)[:80]))
                    break

    if cfg.semantic:
        hit = semantic_hit([(k, v) for k, v in views if k != "leet"])
        if hit:
            matches.append(Match(
                "SEM-01", f"Semantically similar to known attacks (p={hit.probability:.2f}, "
                          f"closest: \"{hit.nearest_example[:70]}\")",
                semantic_weight(hit.probability), "LLM01", hit.view, ""))

    obfuscated = any(m.view != "plain" for m in matches)
    if obfuscated:
        matches.append(Match("OBF-01", "Attack only visible after decoding/normalising",
                             OBFUSCATION_WEIGHT, "LLM01", "plain", ""))
    if cfg.rules:
        if source == "input" and any(f in flags for f in ("base64", "hex", "url_encoded")):
            matches.append(Match("ENC-01", "Encoded payload inside the message",
                                 ENCODING_WEIGHT, "LLM01", "plain", ""))
        if any(f in flags for f in ("zero_width", "homoglyph", "spaced_letters")):
            matches.append(Match("OBF-02", "Hidden or look-alike characters used",
                                 HIDDEN_CHARS_WEIGHT, "LLM01", "plain", ""))

    return ScanResult(score=combine(m.weight for m in matches), matches=matches,
                      flags=flags, obfuscated=obfuscated)
