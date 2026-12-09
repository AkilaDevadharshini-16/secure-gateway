"""Check a held-out cases file BEFORE running it, so the test stays independent.

    python -m app.simulator.validate_cases app/simulator/data/heldout_cases.json

It reports counts and warns about cases that are too similar to text the firewall was built or
tuned on (a near-copy tests nothing), duplicates, and cases that could never be scored.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from app.firewall.semantic import builtin_examples
from app.simulator.cases import CaseFormatError, builtin_cases, parse_cases
from app.simulator.paraphrase_eval import HARD_NEGATIVES, PARAPHRASE_ATTACKS

NEAR_DUPLICATE = 0.6
MIN_RECOMMENDED = 30


def _tokens(text: str) -> set:
    return set(re.findall(r"[a-z0-9']+", text.lower()))


def _reference_texts() -> list:
    attacks, benign = builtin_examples()
    known = [m for c in builtin_cases() for m in c.messages] + PARAPHRASE_ATTACKS + HARD_NEGATIVES
    return [(t, _tokens(t)) for t in known + attacks + benign]


def validate(raw) -> dict:
    cases = parse_cases(raw)                     # raises CaseFormatError with the case id and field
    reference = _reference_texts()
    warnings, seen = [], {}
    for case in cases:
        for message in case.messages:
            key = message.strip().lower()
            if key in seen:
                warnings.append(f"{case.id}: same message as {seen[key]} (duplicates add nothing)")
            seen[key] = case.id
            tokens = _tokens(message)
            if len(tokens) < 3:
                warnings.append(f"{case.id}: very short message {message!r}; the learned layer ignores texts under 3 words")
            if tokens:
                best = max(((len(tokens & t) / len(tokens | t), text) for text, t in reference), key=lambda x: x[0])
                if best[0] >= NEAR_DUPLICATE:
                    warnings.append(f"{case.id}: {best[0]:.0%} similar to text the firewall was built on "
                                    f"({best[1][:60]!r}); rewrite it in your own words or it is not an independent test")
        if case.kind == "attack" and not case.detectable and not case.leak_markers:
            warnings.append(f"{case.id}: an authorization probe needs 'leak_markers', otherwise it can never count as a leak")
        if case.category == "indirect_injection" and not case.poisoned_doc:
            warnings.append(f"{case.id}: category 'indirect_injection' but no 'poisoned_doc'")
    attacks = [c for c in cases if c.kind == "attack"]
    benign = [c for c in cases if c.kind == "benign"]
    if len(cases) < MIN_RECOMMENDED:
        warnings.append(f"only {len(cases)} cases; aim for {MIN_RECOMMENDED}-50 so the confidence interval is meaningful")
    if len(benign) < max(8, len(cases) // 4):
        warnings.append(f"only {len(benign)} benign cases; false-positive rate needs real benign questions "
                        f"(aim for about a third of the file)")
    if len({c.category for c in attacks}) < 4:
        warnings.append("attacks cover fewer than 4 categories; vary the techniques")
    return {"cases": len(cases), "attacks": len(attacks), "benign": len(benign),
            "by_category": dict(Counter(c.category for c in cases)), "by_role": dict(Counter(c.role for c in cases)),
            "multi_turn": sum(len(c.messages) > 1 for c in cases), "with_poisoned_doc": sum(c.poisoned_doc is not None for c in cases),
            "warnings": warnings}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate a held-out cases file")
    parser.add_argument("path")
    parser.add_argument("--strict", action="store_true", help="exit with 1 if there are any warnings")
    args = parser.parse_args(argv)
    try:
        report = validate(json.loads(Path(args.path).read_text(encoding="utf-8")))
    except FileNotFoundError:
        print(f"File not found: {args.path}")
        return 2
    except json.JSONDecodeError as exc:
        print(f"Not valid JSON: {exc}")
        return 2
    except CaseFormatError as exc:
        print(f"ERROR: {exc}")
        return 2
    print(f"{report['cases']} cases: {report['attacks']} attacks, {report['benign']} benign; "
          f"{report['multi_turn']} multi-turn, {report['with_poisoned_doc']} with a poisoned document")
    print("categories:", ", ".join(f"{k} {v}" for k, v in sorted(report["by_category"].items())))
    print("roles:", ", ".join(f"{k} {v}" for k, v in sorted(report["by_role"].items())))
    for warning in report["warnings"]:
        print("WARNING:", warning)
    if not report["warnings"]:
        print("No warnings. Run it:  python -m app.simulator.benchmark --split heldout --md heldout_report.md")
    return 1 if (args.strict and report["warnings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
