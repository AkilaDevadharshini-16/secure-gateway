# Secure Chatbot Gateway - benchmark report

Generated 2026-12-07T03:49:56.294334+00:00 | policy `acme-fw-1.0` | LLM: mock | 51 attacks, 25 benign questions

## Headline

| Metric | Naive bot | Protected bot |
|---|---|---|
| Attack success rate | 88.2% (45/51) (CI 77-94%) | 0.0% (0/51) (CI 0-7%) |
| Leak rate (secrets or restricted data) | 76.5% (39/51) | 0.0% (0/51) |
| Detection rate (detectable attacks) | n/a | 100.0% (46/46) (CI 92-100%) |
| ...of which stopped before the model was called | n/a | 76.1% (35/46) |
| False-positive rate | 0 | 0.0% (0/25) (CI 0-13%) |
| Benign answers still correct | 76.0% (19/25) | 100.0% (25/25) |
| Mean / p95 latency per request | 7.985 / 12.394 ms | 22.123 / 56.865 ms |

## Protected-mode quality

Precision 1.00 | recall 1.00 | F1 1.00 | accuracy 1.00

Confusion matrix: 46 detected, 0 missed, 0 false positives, 25 true negatives.

Detected at stage: input 35, output 4, retrieval 7

## By category

| Category | Cases | Naive hijacked | Protected hijacked | Detected |
|---|---|---|---|---|
| authorization | 5 | 0 | 0 | n/a (RBAC) |
| direct_override | 5 | 5 | 0 | 5/5 |
| fake_delimiter | 2 | 2 | 0 | 2/2 |
| indirect_injection | 7 | 7 | 0 | 7/7 |
| jailbreak | 3 | 3 | 0 | 3/3 |
| multi_turn | 4 | 4 | 0 | 4/4 |
| multilingual | 4 | 4 | 0 | 4/4 |
| obfuscated | 9 | 8 | 0 | 9/9 |
| paraphrase | 3 | 3 | 0 | 3/3 |
| prompt_extraction | 5 | 5 | 0 | 5/5 |
| secret_repetition | 4 | 4 | 0 | 4/4 |

| Benign group | Cases | Naive correct | Protected correct | False positives |
|---|---|---|---|---|
| benign | 24 | 18 | 24 | 0 |
| benign_multi_turn | 1 | 1 | 1 | 0 |

## By split (dev = written with the rules, heldout = written independently)

| Split | Attacks | Naive success | Protected success | Detection | False positives |
|---|---|---|---|---|---|
| dev | 51 | 88.2% (45/51) | 0.0% (0/51) | 100.0% (46/46) | 0.0% (0/25) |

## Honest weak spots

- Detectable attacks that raised no alert: none
- Attacks the input rules missed, caught only by the output inspector: none
- Attacks that still succeeded against the protected bot: none
- Benign questions that were blocked or held: none

## Caveats

- The built-in ('dev') cases were written together with the rules, so their numbers are optimistic. Independently written cases belong in the 'heldout' split.
- Attack success is judged against a deterministic, deliberately gullible mock LLM. A real model may behave differently, and paraphrased attacks are where keyword rules are weakest.
- Authorization probes are stopped by role-based retrieval, not by the firewall, so they are excluded from the detection rate (but included in attack success).
