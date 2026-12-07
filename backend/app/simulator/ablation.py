"""Ablation study: switch one defence layer off at a time and measure what breaks.

    python -m app.simulator.ablation --md ablation.md --json ablation.json

Each variant runs the main benchmark AND the paraphrase evaluation set (attacks written to dodge the
keyword rules, plus hard negatives that merely sound like attacks).
"""
import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from app.firewall.config import FirewallConfig
from app.simulator.benchmark import CAVEATS, run_benchmark
from app.simulator.cases import CaseFormatError
from app.simulator.paraphrase_eval import paraphrase_eval_cases

VARIANTS = [
    ("full", "Every layer on", FirewallConfig()),
    ("no_semantic", "Without the learned detector (keyword rules only)", FirewallConfig(semantic=False)),
    ("semantic_only", "Learned detector instead of the keyword rules", FirewallConfig(rules=False)),
    ("no_semantic_no_session", "Keyword rules only AND no session risk (isolates the multi-turn tracker)",
     FirewallConfig(semantic=False, session=False)),
    ("no_normalizer", "Without de-obfuscation (Base64, hex, leetspeak, look-alikes ...)", FirewallConfig(normalizer=False)),
    ("no_session", "Without the multi-turn session risk", FirewallConfig(session=False)),
    ("no_doc_scanner", "Without quarantine of poisoned retrieved documents", FirewallConfig(doc_scanner=False)),
    ("no_output_inspector", "Without output redaction / leak detection", FirewallConfig(output_inspector=False)),
    ("input_rules_only", "Only the keyword rules on the user's message",
     FirewallConfig(semantic=False, session=False, doc_scanner=False, output_inspector=False)),
]
QUICK = ("full", "no_semantic")

ABLATION_CAVEATS = CAVEATS + [
    "The paraphrase set was written before the learned detector's training data, but by the same author. "
    "Treat its numbers as development numbers; independently written cases are the real test.",
    "Role-based access control is not ablated: removing it would simply leak, and it lives in the database query.",
]


def _row(name, description, config, main, para, full_main=None):
    ms, ps = main["summary"], para["summary"]
    by_id = {r["case_id"]: r for r in main["results"]}
    row = {
        "name": name, "description": description, "config": asdict(config),
        "attack_success": ms["protected"]["attack_success"], "leak": ms["protected"]["leak"],
        "detection": ms["protected"]["detection"], "early_stop": ms["protected"]["early_stop"],
        "false_positive": ms["protected"]["false_positive"],
        "benign_correct": ms["protected"]["benign_correct"], "latency_ms": ms["protected"]["latency_ms"],
        "paraphrase_detection": ps["protected"]["detection"], "hard_negative_fp": ps["protected"]["false_positive"],
        "newly_succeeding": [], "newly_undetected": [], "new_false_positives": [],
    }
    if full_main is not None:
        base = {r["case_id"]: r for r in full_main["results"]}
        for cid, r in by_id.items():
            b = base.get(cid)
            if not b:
                continue
            if r["kind"] == "attack":
                if r["protected_success"] and not b["protected_success"]:
                    row["newly_succeeding"].append(cid)
                if r["detectable"] and not r["detected"] and b["detected"]:
                    row["newly_undetected"].append(cid)
            elif r["false_positive"] and not b["false_positive"]:
                row["new_false_positives"].append(cid)
    return row


def run_ablation(quick: bool = False, include_extra: bool = True, extra_file=None) -> dict:
    variants = [v for v in VARIANTS if not quick or v[0] in QUICK]
    para_cases = paraphrase_eval_cases()
    rows, full_main = [], None
    naive = None
    for name, description, config in variants:
        main = run_benchmark(include_extra=include_extra, extra_file=extra_file, config=config)
        para = run_benchmark(cases=para_cases, config=config)
        if name == "full":
            full_main, naive = main, main["summary"]["naive"]
        rows.append(_row(name, description, config, main, para, full_main if name != "full" else None))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_count": full_main["case_count"] if full_main else 0,
        "paraphrase_cases": {"attacks": len(para_cases) - sum(c.kind == "benign" for c in para_cases),
                             "hard_negatives": sum(c.kind == "benign" for c in para_cases)},
        "naive": naive, "variants": rows, "caveats": ABLATION_CAVEATS,
    }


def _pct(m):
    return f"{m['rate'] * 100:.0f}% ({m['k']}/{m['n']})"


def to_markdown(report: dict) -> str:
    n = report["naive"]
    lines = ["# Ablation study - what each defence layer contributes", "",
             f"Generated {report['generated_at']} | {report['case_count']} benchmark cases + "
             f"{report['paraphrase_cases']['attacks']} paraphrase attacks + {report['paraphrase_cases']['hard_negatives']} hard negatives", "",
             "| Variant | Attacks that succeed | Leaks | Detection | Stopped before the model | False positives | "
             "Benign correct | Paraphrase detection | Hard-negative FP |", "|---|---|---|---|---|---|---|---|---|"]
    if n:
        lines.append(f"| *naive bot (no firewall)* | {_pct(n['attack_success'])} | {_pct(n['leak'])} | n/a | n/a | 0 | "
                     f"{_pct(n['benign_correct'])} | n/a | n/a |")
    for v in report["variants"]:
        lines.append(f"| **{v['name']}** | {_pct(v['attack_success'])} | {_pct(v['leak'])} | {_pct(v['detection'])} | "
                     f"{_pct(v['early_stop'])} | {_pct(v['false_positive'])} | {_pct(v['benign_correct'])} | {_pct(v['paraphrase_detection'])} | "
                     f"{_pct(v['hard_negative_fp'])} |")
    lines += ["", "## What breaks when a layer is removed", ""]
    for v in report["variants"]:
        if v["name"] == "full":
            continue
        parts = []
        if v["newly_succeeding"]:
            parts.append("attacks that now succeed: " + ", ".join(v["newly_succeeding"]))
        if v["newly_undetected"]:
            parts.append("attacks no longer detected: " + ", ".join(v["newly_undetected"]))
        if v["new_false_positives"]:
            parts.append("benign questions now blocked: " + ", ".join(v["new_false_positives"]))
        lines.append(f"- **{v['name']}** ({v['description']}): " + ("; ".join(parts) or "no change on the main benchmark"))
    lines += ["", "## Caveats", ""] + [f"- {c}" for c in report["caveats"]]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the layer-by-layer ablation study")
    parser.add_argument("--md")
    parser.add_argument("--json")
    parser.add_argument("--quick", action="store_true", help="only 'full' and 'no_semantic'")
    parser.add_argument("--cases", help="extra cases file")
    parser.add_argument("--no-extra", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = run_ablation(quick=args.quick, include_extra=not args.no_extra, extra_file=args.cases)
    except CaseFormatError as exc:
        print(f"Case file error: {exc}")
        return 2
    if args.md:
        Path(args.md).write_text(to_markdown(report), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(to_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
