"""Check that the configured model provider works before you start a long benchmark.

    python -m app.rag.llm_check
    python -m app.rag.llm_check --llm-mode openai_compatible --model llama3.2
"""
import argparse
import time

from app.config import settings
from app.rag.llm import LLMError, missing_llm_settings, preflight, settings_hint


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Send one tiny request to the configured model")
    parser.add_argument("--llm-mode")
    parser.add_argument("--model")
    parser.add_argument("--base-url")
    args = parser.parse_args(argv)
    missing = missing_llm_settings()
    if missing:
        print(settings_hint(missing))
        return 1
    for key, value in (("llm_mode", args.llm_mode), ("llm_model", args.model), ("llm_base_url", args.base_url)):
        if value:
            setattr(settings, key, value)
    print(f"mode={settings.llm_mode} model={getattr(settings, 'llm_model', '') or '(none)'} "
          f"url={getattr(settings, 'llm_base_url', '')}")
    started = time.perf_counter()
    try:
        reply = preflight()
    except LLMError as exc:
        print(f"FAILED: {exc}")
        return 1
    print(f"OK in {(time.perf_counter() - started) * 1000:.0f} ms. The model said: {reply[:80]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
