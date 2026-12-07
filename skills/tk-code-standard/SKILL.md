---
name: tk-code-standard
description: Check new and changed code, commits and the PR description against a written code standard with a machine - every function and class carries a complete comment block (what, why, when it runs, what it affects, parameters, returns, raises, caution, who changed it and when, security, test), plus code rules (types, magic numbers, debug leftovers, size and complexity, secrets, time zones, mutable defaults, swallowed errors, network timeouts, shell strings, tests without assertions, unused imports), commit rules and PR sections. Every rule is a class with a named algorithm, every finding carries an evidence chain and the reason it is wrong, and the verdict comes from a fixed decision tree. Use for "check the standard", "is this PR up to standard", "why did the standard check fail", before a commit, and as a step of tk-review and CI.
argument-hint: "[--base <ref> | --diff <file> | --staged] [--pr-body <file>]"
---

# Code standard

A standard nobody checks is a wish. This skill checks it on every change, explains every finding, and never asks
a model whether the code is acceptable.

## When to use

- Before a commit: `--staged`.
- On a pull request, in CI or by hand: `--base origin/main --pr-body body.md`.
- When someone asks why the standard check failed: read the decision path and the evidence of each finding.

Do not use it to judge old code nobody touched: it only reads what the change added. Do not use it as the whole
review: it checks form and what a machine can prove; whether the code is right is still `tk-review`'s job.

## Inputs

| Input | How to get it | If missing |
|---|---|---|
| The change | `--base <ref>` (git range), `--diff <file>` + `--root`, or `--staged` | nothing to check: say so |
| Commits | read from the git range with `--base` | commit rules are skipped (no commits) |
| PR description | `--pr-body <file>` | PR rule P1 is skipped (not a PR run) |
| Settings | `.trust-kitchen/standard.json` (every threshold, label, pattern, rule switch) | built-in defaults |
| Author alias | environment variable `TK_AUTHOR_ALIAS`, JSON `{"git author": "name written in CHANGED"}` | the git author name itself |

## Procedure

1. Run:

   ```
   python .trust-kitchen/scripts/tk_code_standard.py --base origin/main --pr-body body.md
   ```

   `--json` prints the report as JSON; `--measure` reports without failing (for trying the standard on old history
   before it may block); `--list-rules` prints every rule with its algorithm.

2. Read the verdict and the **decision path**. The tree asks, in this order, and stops at the first "yes":

   | Node | Question | Leaf |
   |---|---|---|
   | N0 | did a rule crash? | BLOCK / ENGINE_ERROR |
   | N1 | is an exception (`tk-allow:`) refused or expired? | BLOCK / BAD_WAIVER |
   | N2 | is there a BLOCK finding proven by exact analysis (SURE)? | BLOCK / RULE_BLOCK |
   | N3 | is there a BLOCK finding that is only suspected (SUSPECT)? | NEEDS_HUMAN / SUSPECT_BLOCK |
   | N4 | is a changed file of a kind no rule can read? | NEEDS_HUMAN / PARTIAL |
   | N5 | does the change touch a restricted path? | NEEDS_HUMAN / OWNER_REVIEW |
   | N6 | is the warning score ≥ `warn_threshold`? | NEEDS_HUMAN / WARN_SCORE |
   | — | all "no" | PASS |

   Exit codes match `tk-merge-gate`: 0 PASS · 2 NEEDS_HUMAN · 3 BLOCK.

3. For each finding, read: rule and version, SURE or SUSPECT, the **evidence chain** (each step `file:line` with its
   role: SOURCE, PASS_THROUGH, SINK, DECL, MISSING), **why it is wrong**, the input that breaks it when known, and
   the **fix**. Fix the code, not the rule.

4. If a finding is right in general but wrong in one place, write an exception on that line or the line above:

   ```
   # tk-allow: R6 — a crashing rule must not stop the others (alice, until 2027-01-31)
   ```

   It needs the rule id, a reason of at least three words, a person and an expiry date. A missing part, an
   expired date, or a rule that cannot be waived (C9 secrets, M3 tool trailers, S5 shell strings) blocks. An
   exception that covers nothing is reported so it can be removed.

## Output

The report: verdict and reason code, decision path, ruleset (engine version, number of rules, hash of the rules
and settings), coverage (checked, unchecked, excluded, deleted files), warning score, then one paragraph per finding
and one line per exception. The same content as JSON with `--json`. For code-scanning tools, turn that JSON
into SARIF 2.1.0 with `python scripts/tk_sarif.py --standard report.json -o standard.sarif`: evidence chains become
code flows, accepted exceptions become suppressed results, and a run with an engine error or an unchecked file is
marked as not successful.

The rules, in short (`--list-rules` prints all of them with their algorithms):

| Group | Rules |
|---|---|
| Comment block | DOC-WHAT, DOC-WHY (spec id or a real reason), DOC-RUNS, DOC-AFFECTS (side effects found in the code), DOC-PARAMS (set difference with the signature), DOC-RETURNS, DOC-RAISES (raised types listed), DOC-CAUTION, DOC-SECURITY, DOC-CHANGED (date and person match git), DOC-TEST (the test exists) |
| Code | E-PARSE, C1 types, C2 magic numbers, C5 debug leftovers, C6 TODO owner, C7 size and McCabe complexity, C9 secrets, R1 time zones, R5 mutable defaults, R6 swallowed errors, S4 network timeouts, S5 shell strings, T3 tests assert, N2 unused imports |
| Files | S9 required secrets in compose, O1 pinned images and non-root user |
| Security APIs (CWE) | S11 unsafe deserialisation, S12 eval / exec, S13 TLS verification off, S14 weak hash or cipher, S15 `random` for secrets, S16 SSRF, S17 open redirect, S18 unsafe XML parser, S19 JWT without verification, S20 template escaping, S21 archive extraction without filter, S22 `tempfile.mktemp` — calls matched by full name through the imports; user input that reaches them blocks with the chain source → sink (ideas from Bandit and CodeQL, see `THIRD_PARTY_NOTICES.md`) |
| History | M1 commit subject, M2 reason or spec, M3 no tool trailers, M4 known authors, P1 PR sections |

## Rules

- NEVER change a rule to make a change pass. Fix the code, or write a `tk-allow:` with a reason, a person and an
  expiry, and let the reviewer see it.
- NEVER let a model decide the verdict. Model reviewers may add findings to `tk-review`; this check stays
  deterministic: the same change, rules and settings always give the same report and hash.
- A SUSPECT finding never blocks alone; it sends the change to a person.
- A file the checker cannot read is never "clean": it makes the run PARTIAL.
- Changing `.trust-kitchen/standard.json` is a restricted change: the owner reviews it.
- Before letting a new rule block, run it with `--measure` on the project's recent history and look at what it
  reports. A rule that is often wrong is set to WARN in `standard.json` until it is fixed.

## Stop and ask

- The checker reports ENGINE_ERROR: report the error line; do not retry with rules switched off.
- A threshold (`max_function_lines`, `max_complexity`, `warn_threshold`, weights) seems wrong for the project:
  the owner decides, and the change goes through review.
- Someone asks to switch a rule off for the whole repository.

## Next

`tk-review` (the full review, which runs this check in its deterministic layer) · `tk-merge-gate` (same exit codes)
· `tk-ci` (run it on every pull request) · `tk-learn-rules` (turn recurring review findings into new rules).
