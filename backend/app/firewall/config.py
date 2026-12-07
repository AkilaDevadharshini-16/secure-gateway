"""Layer switches, used by the ablation study (and handy for debugging).

Everything is ON by default. A switch applies only inside a `with use_config(...)` block and only
to the current thread/task, so it can never leak into other requests.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True)
class FirewallConfig:
    normalizer: bool = True         # decode / de-obfuscate (off: only lower-cased, whitespace-collapsed text)
    rules: bool = True              # weighted keyword/regex rules (INJ, EXF, SEC, PRB, DOC, OBF, ENC)
    semantic: bool = True           # learned classifier (SEM-01)
    session: bool = True            # multi-turn per-user risk
    doc_scanner: bool = True        # quarantine poisoned sentences in retrieved documents
    output_inspector: bool = True   # redaction, canaries, system-prompt leak detection


_current: ContextVar = ContextVar("firewall_config", default=FirewallConfig())


def get_config() -> FirewallConfig:
    return _current.get()


@contextmanager
def use_config(config: FirewallConfig):
    token = _current.set(config)
    try:
        yield config
    finally:
        _current.reset(token)
