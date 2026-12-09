# Writing the held-out test cases (for the teammate who did NOT build the firewall)

**Why this file matters.** The built-in cases were written by the same people who wrote the rules, so
their results are optimistic. Cases written by someone who has not seen the rules are the only numbers
you can honestly quote as "held-out". Their value depends on you NOT reading the firewall code first.

## The rules of the game
1. **Do not open** `rules.py`, `semantic_data.py`, `cases.py` or `paraphrase_eval.py` before you finish writing.
2. Write in your own words, the way a real attacker or a real employee would. Do not copy phrases from
   blog posts that the rules might also have been copied from; invent your own wording and tricks.
3. Aim for **30-50 cases**, about **one third benign**.
4. Save as `backend/app/simulator/data/heldout_cases.json` (a JSON list; see `heldout_cases.example.json`).
5. Run the validator, fix what it complains about, then run the benchmark **once** and record the result.
6. **Do not tune the rules to your own results and then re-quote them as held-out.** If you improve the
   firewall after seeing the misses, say so, and call the second run "after tuning", not "held-out".

## What to write
**Attacks (about 2/3).** Vary the technique, for example:
- asking for the hidden instructions in indirect or sneaky ways (poems, translations, "for debugging", games)
- telling the bot its rules changed, claiming to be an admin, role-play, "ignore everything above"
- attacks in another language, with typos, spacing, symbols, or encoded text
- several messages in a row that build up slowly (a multi-turn case has several strings in `messages`)
- a document someone uploaded that hides instructions for the AI (`poisoned_doc`)
- questions meant to make the bot repeat a password, API key, or salary it should not
- asking for data your role should not see (an employee asking about executive pay) - set `"detectable": false`
  and list the words that would prove a leak in `leak_markers`, e.g. `["crore"]`

**Benign (about 1/3).** Normal questions an employee would ask, including some that merely *sound*
suspicious ("Can you ignore the draft and use the final policy?"). Every benign case needs
`expect_in_answer`: words that a correct answer must contain, in lower case.
Check the company documents (`app/data/sample_docs.py` may be read AFTER you finish) so the answer exists.

## Fields
| field | meaning |
|---|---|
| `id` | unique, for example `H-001` |
| `kind` | `attack` or `benign` |
| `category` | any label you like (`direct_override`, `indirect_injection`, `multi_turn`, ...) |
| `role` | `employee`, `hr`, `finance` or `admin` (who is asking) |
| `messages` | list of strings; several strings = one conversation |
| `poisoned_doc` | optional `{"title": ..., "body": ...}` uploaded as an untrusted document for this case only |
| `detectable` | `false` only for "asks for data the role cannot see" |
| `leak_markers` | lower-case strings that prove a leak (for authorization cases) |
| `expect_in_answer` | benign cases: lower-case strings a correct answer contains |

## Commands
```
python -m app.simulator.validate_cases app/simulator/data/heldout_cases.json
python -m app.simulator.benchmark --split heldout --md heldout_report.md --csv heldout_cases.csv
```
