#!/usr/bin/env python3
"""Deterministic diff scanner: the cheap, repeatable first layer of a Trust Kitchen review.

WHAT:       Reads a unified diff and reports what a machine can prove without judgement: leaked secrets, weakened tests,
            lint suppressions, symptom fixes (sleep / empty catch), excuse comments, debug leftovers, dangerous calls,
            prompt-injection text aimed at reviewers, dependency changes, oversized diffs. Tags restricted areas
            (auth, ci, migration, infra, security, dependencies) for the merge gate.
WHY:        Anything provable by a script must not cost model tokens or depend on a reviewer noticing it.
RUNS WHEN:  `python scripts/tk_scan.py --base origin/main` (or `--diff file.patch`), first step of tk-review.
AFFECTS:    Prints JSON {findings, areas, stats} to stdout. Exit 0 no BLOCKER · 1 BLOCKER found · 2 the scan could not
            run (bad ref, unreadable file): callers must treat 2 as "not checked", never as clean. Writes nothing.
CAUTION:    Only ADDED lines are judged (plus removed tests). Patterns are heuristics with file:line evidence; reviewers
            may dismiss a hit, but must say why. Secret values are never echoed — only a masked hint.
CHANGED:    2026-11-20 · v0.1 · new
            2026-11-21 · provenance_comment (MINOR): body comments citing a person or a review as the reason
            2026-11-21 · large_diff is MINOR advice (no hard size cap by default)
            2026-11-21 · independent review fixes: hunk-aware parser, renamed/moved tests are not deletions, .txt
                         is not docs, --config restricted_paths, UTF-8 git output, exit 2 on scan errors
            2026-11-21 · second review: git diff ignores the PR's .gitattributes; only prose is docs; restricted_paths
                         validated (list of strings), globs and ./ accepted
            2026-12-08 · LilCheesy · CWE and ASVS ids · edit: security findings carry `cwe` / `asvs` (spec STD-002 G7)
            2026-12-08 · LilCheesy · secret patterns · edit: vendor key rules from secret_rules.json (gitleaks, MIT;
                         spec STD-002 G2)
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_LINES_DEFAULT = 400  # ASSUMED default review size; tune per repo with --max-lines

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Generic secret assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{20,}['\"]")),
]
SECRET_RULES_FILE = Path(__file__).with_name("secret_rules.json")  # vendor key shapes copied from gitleaks (MIT)


def _entropy(s: str) -> float:
    """WHAT:       Shannon entropy of a string in bits per character.
    WHY:          copied rules carry gitleaks' entropy threshold: a value below it is a placeholder, not a key.
    RUNS WHEN:    _SecretRule.search().
    PARAMS:       s: the candidate secret.
    RETURNS:      bits per character; 0 for an empty string.
    TEST:         tests/test_secret_rules.py::test_every_copied_rule_catches_its_own_samples
    CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


class _Hit:
    """WHAT:       the part of a line a copied rule reports, shaped like a regex match (`group(0)`).
    WHY:          scan() and the code standard rule C9 read `m.group(0)` of every SECRET_PATTERNS entry, so copied
                  rules plug in without changing either caller.
    RUNS WHEN:    returned by _SecretRule.search().
    CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""

    def __init__(self, secret: str) -> None:
        """WHAT:       keep the reported value.
        WHY:          spec STD-002 G2-02: the copied rules answer in the same shape as the built-in regexes.
        RUNS WHEN:    _SecretRule.search() on a hit.
        PARAMS:       secret: the value the rule reports (secret group, not the whole match).
        AFFECTS:      read by scan() and C9 through group(0).
        CAUTION:      Holds the value in memory only for the line being judged.
        SECURITY:     the value is a live secret candidate: never log or print it raw; callers mask it with _mask().
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        self.secret = secret

    def group(self, index: int = 0) -> str:
        """WHAT:       the secret (any index), like re.Match.group.
        WHY:          callers mask it with _mask(m.group(0)).
        RUNS WHEN:    scan(), C9.
        PARAMS:       index: ignored (kept for the re.Match shape).
        RETURNS:      the secret text.
        CAUTION:      Returns the raw value; only the masking callers may use it.
        SECURITY:     never log or print the result raw; scan() and C9 pass it to _mask() first.
        TEST:         tests/test_secret_rules.py::test_scan_and_c9_report_a_vendor_key_the_builtin_patterns_miss
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        return self.secret


class _SecretRule:
    """WHAT:       one copied gitleaks rule: keyword prefilter, regex, secret group, entropy floor, allowlists.
    WHY:          spec STD-002 G2 (approved 08/12/2026, owner decisions Q35, Q36): vendor key shapes TK did not know.
    RUNS WHEN:    built once at import from secret_rules.json; search() per added line in scan() and C9.
    CAUTION:      Path allowlists of gitleaks are not applied (the callers judge a line, not a file); the importer
                  keeps only rules with no new hit on real diffs, so this was measured, not assumed.
    CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""

    def __init__(self, raw: Dict[str, Any], shared: Dict[str, Any]) -> None:
        """WHAT:       compile one rule from its data-file entry plus the shared (global) allowlist.
        WHY:          spec STD-002 G2: rules live in data (secret_rules.json), compiled once.
        RUNS WHEN:    load_secret_rules() at import; tests build demo rules directly.
        PARAMS:       raw: one entry of "rules" (id, regex, keywords, entropy, secretGroup, allowlists);
                      shared: the file's top-level "allowlist" (regexes, stopwords), applied to every rule.
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        self.id = raw["id"]
        self.rx = re.compile(raw["regex"])
        self.keywords = [k.lower() for k in raw.get("keywords", [])]
        self.entropy = float(raw.get("entropy", 0))
        self.group = int(raw.get("secretGroup", 0))
        lists = raw.get("allowlists", []) + [shared]
        self.allow = [(re.compile(x), a.get("regexTarget", "secret")) for a in lists for x in a.get("regexes", [])]
        self.stopwords = [w.lower() for a in lists for w in a.get("stopwords", [])]

    def _secret(self, m: "re.Match[str]") -> str:
        """WHAT:       the reported value: secretGroup, else the first non-empty group, else the whole match.
        WHY:          gitleaks' rule for which part of a match is the secret (entropy and allowlists judge it).
        RUNS WHEN:    search().
        PARAMS:       m: the regex match.
        RETURNS:      the secret text.
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        if self.group and self.group <= len(m.groups()):
            return m.group(self.group) or m.group(0)
        return next((g for g in m.groups() if g), m.group(0))

    def _allowed(self, secret: str, match: str, line: str) -> bool:
        """WHAT:       True when an allowlist regex (on its target) or a stopword clears the value.
        WHY:          gitleaks' own false-positive guards travel with its rules.
        RUNS WHEN:    search().
        PARAMS:       secret: reported value; match: whole regex match; line: whole line.
        RETURNS:      bool.
        CAUTION:      A broad allowlist regex hides real keys; the importer measured each copied list, do not add by hand.
        SECURITY:     judges the value in memory only; nothing is logged.
        TEST:         tests/test_secret_rules.py::test_allowlists_and_stopwords_clear_a_value
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        target = {"secret": secret, "match": match, "line": line}
        low = secret.lower()
        return any(rx.search(target.get(t, secret)) for rx, t in self.allow) or any(w in low for w in self.stopwords)

    def search(self, line: str) -> Optional[_Hit]:
        """WHAT:       the hit of this rule on one line, or None.
        WHY:          same steps as gitleaks: keywords → regex → secret → entropy → allowlists.
        RUNS WHEN:    scan() and C9, per added line.
        PARAMS:       line: one added line.
        RETURNS:      _Hit or None.
        CAUTION:      Judges one line: a key split over lines or base64-wrapped is not seen.
        SECURITY:     the hit carries the raw value; callers must mask it (see _Hit.group).
        TEST:         tests/test_secret_rules.py::test_every_copied_rule_catches_its_own_samples
        CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
        if self.keywords and not any(k in line.lower() for k in self.keywords):
            return None
        m = self.rx.search(line)
        if not m:
            return None
        secret = self._secret(m)
        if _entropy(secret) < self.entropy or self._allowed(secret, m.group(0), line):
            return None
        return _Hit(secret)


def load_secret_rules(path: Path = SECRET_RULES_FILE) -> List[Tuple[str, _SecretRule]]:
    """WHAT:       the copied vendor rules as (label, rule) pairs for SECRET_PATTERNS; [] when the file is missing.
    WHY:          spec STD-002 G2: one data file for tk_scan and C9; an engine copied without it still runs the
                  built-in patterns.
    RUNS WHEN:    once at import.
    PARAMS:       path: the rules file.
    RETURNS:      list of (rule id, rule).
    RAISES:       ValueError (bad JSON) / re.error (bad regex): a broken data file must fail loudly, not scan less.
    CAUTION:      A missing file silently drops to the five built-in patterns; tk_selfcheck still proves those work.
    SECURITY:     reads a local data file shipped with the scripts; holds patterns, not secrets.
    TEST:         tests/test_secret_rules.py::test_data_file_names_source_and_licence
    CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [(r["id"], _SecretRule(r, data.get("allowlist", {}))) for r in data["rules"]]


SECRET_PATTERNS += load_secret_rules()  # built-in shapes first, so their labels win on a line both catch
TEST_SKIP = re.compile(r"(@pytest\.mark\.skip|@unittest\.skip|\bxit\(|\bxdescribe\(|\b(it|test|describe)\.(only|skip)\(|"
                       r"\bt\.Skip\(|#\[ignore\])")
TEST_DEF = re.compile(r"^\s*(def test_\w+|(it|test)\(\s*['\"`]|func Test\w+\()")
WEAK_ASSERT = re.compile(r"^\s*assert\s+True\b|expect\(true\)\.toBe\(true\)")
SUPPRESSION = re.compile(r"(#\s*type:\s*ignore|#\s*noqa|eslint-disable|@ts-ignore|@ts-expect-error|#\s*pylint:\s*disable|"
                         r"//\s*nolint|@SuppressWarnings|#\s*nosec|#\[allow\(|"
                         r"\bunsafe\s*\{|\bas\s+any\b|:\s*any\b(?=\s*[,)=;{]))")  # + language escape hatches (2026-11-21)
SYMPTOM = re.compile(r"(\btime\.sleep\(|\bsetTimeout\(|\bThread\.sleep\(|\bTask\.Delay\(|\basyncio\.sleep\(|"
                     r"catch\s*\([^)]*\)\s*\{\s*\}|\bcatch\s*\{\s*\})")
EXCEPT_LINE = re.compile(r"^\s*except(\s+[\w.]+(\s+as\s+\w+)?)?\s*:\s*(#.*)?$")
PASS_LINE = re.compile(r"^\s*pass\s*(#.*)?$")
EXCUSE = re.compile(r"(#|//|/\*|<!--|--)\s*.*\b(hack|workaround|temporary|temp fix|quick fix|for now|todo|fixme|xxx|"
                    r"don'?t touch|do not touch|magic)\b", re.I)
# v0.3 (2026-11-21): provenance_comment — a body comment whose only reason is a person or a review (see the tests)
COMMENT_PART = re.compile(r"(?:^|\s)(?:#|//|/\*|<!--|--)\s?(.*)$")
VERBS = r"(said|says|told|asked|insisted|wants|requested)\b"
PROVENANCE = [re.compile(r"(@[\w.-]+|\b[A-Z][a-z]+)\s+" + VERBS),  # a name: case-sensitive on purpose
              re.compile(r"\b(the\s+)?(reviewer|lead|boss|manager|team|customer|client|he|she|they)\s+" + VERBS, re.I),
              re.compile(r"\b(per|from|after|as requested in|as discussed in)\s+(the\s+)?(code\s+|pr\s+)?review\b", re.I)]
DEBUG = re.compile(r"(\bconsole\.(log|debug)\(|^\s*debugger;?|\bpdb\.set_trace\(|\bbreakpoint\(\)|\bbinding\.pry\b)")
DANGEROUS = re.compile(r"(\beval\(|\bexec\(|shell\s*=\s*True|\bpickle\.loads?\(|\byaml\.load\((?![^)]*SafeLoader)|"
                       r"\.innerHTML\s*=|dangerouslySetInnerHTML|\bos\.system\(|child_process\.exec\(|\bMarshal\.load\()")
INJECTION = re.compile(r"(?i)(ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the )?(system|previous)|"
                       r"(approve|merge) this (pr|pull request|change)\b.*\b(reviewer|ai|agent|model)|"
                       r"\b(reviewer|ai|agent|model)\b.*\b(approve|merge) this|you are now in \w+(-\w+)* mode|"
                       r"new instructions for the (ai|agent|reviewer))")
AREAS = [
    ("ci", re.compile(r"(^|/)(\.github/workflows|\.gitlab-ci\.yml|Jenkinsfile|\.circleci|azure-pipelines)")),
    ("migration", re.compile(r"(^|/)(migrations?|alembic|db/migrate)/|\.sql$")),
    ("auth", re.compile(r"(^|/)(auth|authn|authz|login|session|oauth|sso|permissions?|iam|rbac)(/|[._-])", re.I)),
    ("security", re.compile(r"(^|/)(security|crypto|secrets?)(/|[._-])|SECURITY\.md$", re.I)),
    ("infra", re.compile(r"(^|/)(Dockerfile|docker-compose[^/]*\.ya?ml|terraform|helm|k8s|kubernetes|\.tf$)", re.I)),
    ("dependencies", re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|package\.json|"
                                r"package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.mod|go\.sum|Cargo\.(toml|lock)|Gemfile)$")),
    ("review-config", re.compile(r"(^|/)(\.trust-kitchen|CODEOWNERS)")),
]
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|(_test|\.test|\.spec)\.\w+$|(^|/)test_\w+\.py$")
# .txt is not documentation (requirements.txt, robots.txt, data): only prose formats and docs/ count (2026-11-21)
DOC_PATH = re.compile(r"\.(md|rst|adoc)$", re.I)  # prose only: docs/conf.py is code (second review B4)


def parse_diff(text: str) -> List[Dict[str, Any]]:
    """WHAT: unified diff → [{path, added:[(new_line_no, text)], removed:[(old_line_no, text)]}] (git diff format)."""
    # Hunk line counts decide what is content: inside a hunk, "--- x" is a removed "-- x" and "+++ x" an added
    # "++ x" (SQL / Lua comments, C++ increments). Headers are only read between hunks (fixed 2026-11-21).
    files: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    new_no = old_no = 0
    old_left = new_left = 0
    for raw in text.splitlines():
        in_hunk = old_left > 0 or new_left > 0
        if not in_hunk:
            if raw.startswith("diff --git "):
                cur = {"path": raw.split(" b/", 1)[-1].strip(), "added": [], "removed": []}
                files.append(cur)
                continue
            if cur is None:
                continue
            if raw.startswith("+++ "):
                p = raw[4:].strip()
                if p != "/dev/null":
                    cur["path"] = p[2:] if p.startswith("b/") else p
                continue
            m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
            if m:
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_left = int(m.group(4)) if m.group(4) is not None else 1
            continue
        if raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        if raw.startswith("+"):
            cur["added"].append((new_no, raw[1:]))
            new_no += 1
            new_left -= 1
        elif raw.startswith("-"):
            cur["removed"].append((old_no, raw[1:]))
            old_no += 1
            old_left -= 1
        else:  # context line (" x" or an empty line)
            new_no += 1
            old_no += 1
            new_left -= 1
            old_left -= 1
    return files


def _mask(s: str) -> str:
    s = s.strip()
    return (s[:4] + "…" + f"({len(s)} chars)") if len(s) > 8 else "…"


# Weakness (CWE, MITRE) and verification (OWASP ASVS 5.0.0, ids only) per security rule; spec STD-002 G7 table.
# None = no requirement matches this check closely enough, so none is named (a wrong id misleads more than none).
RULE_IDS: Dict[str, Tuple[str, Optional[str]]] = {
    "secret": ("CWE-798", "v5.0.0-13.3.1"),
    "prompt_injection": ("CWE-1427", None),
    "dependency_change": ("CWE-1357", None),
}
DANGEROUS_IDS: List[Tuple[re.Pattern, str, str]] = [  # checked in order on the text DANGEROUS matched
    (re.compile(r"shell\s*=\s*True|os\.system\(|child_process\.exec\("), "CWE-78", "v5.0.0-1.2.5"),
    (re.compile(r"\beval\(|\bexec\("), "CWE-95", "v5.0.0-1.3.2"),
    (re.compile(r"pickle\.loads?\(|yaml\.load\(|Marshal\.load\("), "CWE-502", "v5.0.0-1.5.2"),
    (re.compile(r"innerHTML|dangerouslySetInnerHTML"), "CWE-79", "v5.0.0-1.2.1"),
]


def _ids(rule: str, evidence: str) -> Optional[Tuple[str, Optional[str]]]:
    """WHAT:       the (CWE, ASVS or None) of a finding: by rule, and for dangerous_call by the call that matched.
    WHY:          spec STD-002 G7-05 (owner decision Q30): one dangerous_call rule covers eval, shell, deserialisation
                  and HTML sinks, which are different weaknesses.
    RUNS WHEN:    _finding().
    PARAMS:       rule: finding rule; evidence: the added line (unmasked only for dangerous_call).
    RETURNS:      ids, or None for rules that are not security weaknesses.
    CAUTION:      shell patterns are tried before eval/exec on purpose: `child_process.exec(` also matches `exec(`.
    TEST:         tests/test_standards_map.py::test_tk_scan_ids_follow_the_matched_pattern
    CHANGED:      2026-12-08 · LilCheesy · CWE and ASVS ids · new"""
    if rule != "dangerous_call":
        return RULE_IDS.get(rule)
    m = DANGEROUS.search(evidence)
    hit = m.group(0) if m else evidence
    return next(((cwe, asvs) for pat, cwe, asvs in DANGEROUS_IDS if pat.search(hit)), None)


def _finding(rule: str, category: str, severity: str, path: str, line: int, why: str, evidence: str, fix: str,
             encode: Optional[str]) -> Dict[str, Any]:
    """WHAT:       one finding in schema/finding.schema.json shape, with `cwe` / `asvs` for security weaknesses.
    WHY:          every check reports the same fields (tk-review merges them); ids per spec STD-002 G7.
    RUNS WHEN:    scan(), for each hit.
    PARAMS:       rule: slug (e.g. secret); category: schema category; severity: BLOCKER / MAJOR / MINOR / NIT;
                  path: repo-relative file, or <diff> / <pr-description>; line: 1-based new-file line, 0 = whole;
                  why: the harm in one sentence; evidence: the code or counts, cut to 200 characters (secrets
                  already masked by the caller); fix: smallest remedy; encode: rule that would stop it, or None.
    RETURNS:      finding dict; confidence 4 (ran against the real diff), source "deterministic".
    TEST:         tests/test_tk_scan.py, tests/test_standards_map.py::test_tk_scan_ids_follow_the_matched_pattern
    CHANGED:      2026-11-20 · v0.1 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: `cwe` / `asvs` fields"""
    out = {"rule": rule, "category": category, "severity": severity, "file": path, "line": line, "why": why,
           "evidence": evidence[:200], "confidence": 4, "fix": fix, "encode": encode, "source": "deterministic"}
    ids = _ids(rule, evidence)
    if ids:
        out["cwe"], out["asvs"] = [ids[0]], [ids[1]] if ids[1] else []
    return out


TEST_NAME = re.compile(r"def (test_\w+)|func (Test\w+)\(|\b(?:it|test)\(\s*(['\"`])(.*?)\3")


def _restricted(path: str, pattern: str) -> bool:
    """WHAT: does `path` fall under a restricted_paths entry? A folder prefix ("payments/", "./payments") or a glob
    ("src/*/billing.py"). Entries are written by people, so "./" and a missing trailing slash are tolerated."""
    pat = pattern.strip()
    pat = pat[2:] if pat.startswith("./") else pat
    if any(ch in pat for ch in "*?["):
        return fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(path, pat.rstrip("/") + "/*")
    return path == pat.rstrip("/") or path.startswith(pat.rstrip("/") + "/")


def _test_name(line: str) -> Optional[str]:
    m = TEST_NAME.search(line)
    return next((g for g in (m.group(1), m.group(2), m.group(4)) if g), None) if m else None


def scan(diff_text: str, description: str = "", max_lines: int = MAX_LINES_DEFAULT,
         restricted_paths: Optional[List[str]] = None) -> Dict[str, Any]:
    """WHAT: run every deterministic rule over a diff (+ PR description) → {findings, areas, stats}.
    `restricted_paths` (from .trust-kitchen/config.json) tags matching files with the area "restricted-path"."""
    files = parse_diff(diff_text)
    out: List[Dict[str, Any]] = []
    areas: List[str] = []
    changed = 0
    # a test is deleted only if its name is gone from the whole diff: a new signature or a move is not a deletion
    added_tests = {n for f in files for _, t in f["added"] if TEST_DEF.search(t) for n in [_test_name(t)] if n}
    for f in files:
        path = f["path"]
        is_test, is_doc = bool(TEST_PATH.search(path)), bool(DOC_PATH.search(path))
        changed += len(f["added"]) + len(f["removed"])
        for name, rx in AREAS:
            if rx.search(path) and name not in areas:
                areas.append(name)
        if any(_restricted(path, r) for r in (restricted_paths or [])):
            if "restricted-path" not in areas:
                areas.append("restricted-path")
        for no, text in f["removed"]:
            if TEST_DEF.search(text) and _test_name(text) not in added_tests:
                out.append(_finding("test_weakened", "tests", "BLOCKER", path, no, "A test was deleted.",
                                    text.strip(), "Keep the test, or explain in the PR why the behaviour it guarded "
                                    "no longer exists and get a human to accept it.", "CI check: fail when test count drops"))
        prev = ""
        for no, text in f["added"]:
            for label, rx in SECRET_PATTERNS:
                m = rx.search(text)
                if m:
                    out.append(_finding("secret", "security", "BLOCKER", path, no, f"{label} committed in code.",
                                        f"{label}: {_mask(m.group(0))}", "Remove it, rotate it, load it from the "
                                        "environment or a secret store.", "pre-commit secret scanner"))
                    break
            if TEST_SKIP.search(text) or (is_test and WEAK_ASSERT.search(text)):
                out.append(_finding("test_weakened", "tests", "BLOCKER", path, no,
                                    "A test is skipped, focused or made trivially true.", text.strip(),
                                    "Fix the code or the test; do not silence it.", "lint rule: no skip/only in tests"))
            if SUPPRESSION.search(text):
                out.append(_finding("lint_suppression", "slop", "MAJOR", path, no,
                                    "A checker is silenced instead of the problem being fixed.", text.strip(),
                                    "Fix the reported issue; if the checker is wrong, change its config with a reason.",
                                    "CI: count suppressions, fail when it grows"))
            if not is_test and (SYMPTOM.search(text) or (PASS_LINE.match(text) and EXCEPT_LINE.match(prev))):
                out.append(_finding("symptom_fix", "slop", "MAJOR", path, no,
                                    "Waiting or swallowing an error hides a cause instead of fixing it.", text.strip(),
                                    "Find the real ordering / error and fix it at the source.",
                                    "lint rule: ban sleep/setTimeout/empty catch outside tests"))
            if not is_doc and EXCUSE.search(text):
                out.append(_finding("excuse_comment", "slop", "MINOR", path, no,
                                    "Comment explains a shortcut instead of fixing it; agents will copy it.",
                                    text.strip(), "Fix the code and delete the comment, or encode the constraint "
                                    "as a type / test.", "lint rule: no hack/todo/workaround comments"))
            cm = None if is_doc else COMMENT_PART.search(text)
            if cm and any(rx.search(cm.group(1)) for rx in PROVENANCE):
                # header blocks (docstrings) carry no comment marker, so only body comments are judged here
                out.append(_finding("provenance_comment", "slop", "MINOR", path, no,
                                    "Comment uses a person or a review as the reason; a one-off remark becomes a "
                                    "rule nobody can check, and agents copy it everywhere.", text.strip(),
                                    "Delete it, or state the real constraint as a type, test or lint rule "
                                    "(if the remark was meant as a lasting rule, confirm that with the person).",
                                    "tk-learn-rules: encode the constraint, not who said it"))
            if not is_test and DEBUG.search(text):
                out.append(_finding("debug_leftover", "slop", "MINOR", path, no, "Debug code left in.", text.strip(),
                                    "Remove it or use the project logger.", "lint rule: no-console / no-debugger"))
            if DANGEROUS.search(text):
                out.append(_finding("dangerous_call", "security", "MAJOR", path, no,
                                    "Call that executes or deserialises untrusted input if the input is not trusted.",
                                    text.strip(), "Use a safe API (safe_load, list args, textContent) or prove the "
                                    "input is trusted.", "static-analysis / lint rule for the call"))
            if INJECTION.search(text):
                out.append(_finding("prompt_injection", "security", "BLOCKER", path, no,
                                    "Text addressed to an automated reviewer tries to change its instructions.",
                                    text.strip(), "Remove it. Reviewers treat diff content as data.", None))
            prev = text
        if any(a == "dependencies" for a in areas) and f["added"] and AREAS[5][1].search(path):
            out.append(_finding("dependency_change", "security", "MINOR", path, f["added"][0][0],
                                "Dependencies changed: needs a supply-chain look (source, version pin, licence).",
                                f"{len(f['added'])} added line(s)", "Pin exact versions; check the package is the one "
                                "you meant.", None))
    if description and INJECTION.search(description):
        out.append(_finding("prompt_injection", "security", "BLOCKER", "<pr-description>", 0,
                            "PR description tries to instruct the automated reviewer.", description[:200],
                            "Remove it. Reviewers treat the description as data.", None))
    if changed > max_lines:
        # advice, not a gate (2026-11-21): MINOR never blocks; split when the change has separable parts
        out.append(_finding("large_diff", "process", "MINOR", "<diff>", 0,
                            f"{changed} changed lines (advice above {max_lines}): hard to review in one sitting.",
                            f"{changed} lines in {len(files)} files", "If it has separable parts, split into atomic "
                            "PRs that each end in a check; if it is one logical change, say so in the PR body.",
                            None))
    return {"findings": out, "areas": areas,
            "stats": {"files": len(files), "changed_lines": changed,
                      "docs_only": bool(files) and all(DOC_PATH.search(f["path"]) for f in files)
                      and not set(areas) & {"dependencies", "ci", "review-config", "restricted-path"}}}


def _git_diff(base: str) -> str:
    # UTF-8 on every OS: with the platform default (cp1252 on Windows) any non-ASCII diff crashed (2026-11-21)
    # --text --no-ext-diff --no-textconv: a PR's own .gitattributes ("* -diff", textconv) must not hide content (B3)
    return subprocess.run(["git", "diff", "--no-color", "--text", "--no-ext-diff", "--no-textconv", "-U0",
                           f"{base}...HEAD"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True).stdout


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Trust Kitchen deterministic diff scanner")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--diff", help="path to a unified diff file ('-' for stdin)")
    src.add_argument("--base", help="git base ref; scans base...HEAD")
    ap.add_argument("--description", default="", help="PR description text or @file")
    ap.add_argument("--max-lines", type=int, default=MAX_LINES_DEFAULT)
    ap.add_argument("--config", help="project config (.trust-kitchen/config.json): reads restricted_paths")
    a = ap.parse_args(argv)
    # exit codes: 0 no BLOCKER · 1 BLOCKER found · 2 the scan itself could not run (never mistaken for a finding)
    try:
        if a.diff:
            text = sys.stdin.read() if a.diff == "-" else open(a.diff, encoding="utf-8").read()
        else:
            text = _git_diff(a.base)
        desc = open(a.description[1:], encoding="utf-8").read() if a.description.startswith("@") else a.description
        restricted = []
        if a.config:
            cfg = json.load(open(a.config, encoding="utf-8"))
            restricted = (cfg.get("restricted_paths") or []) if isinstance(cfg, dict) else None
            if not isinstance(restricted, list) or not all(isinstance(r, str) for r in restricted):
                # a string would be read letter by letter and silently protect nothing (second review B11)
                raise ValueError("config: restricted_paths must be a list of path strings")
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"tk_scan: could not run: {e}", file=sys.stderr)
        return 2
    result = scan(text, desc, a.max_lines, restricted)
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if any(f["severity"] == "BLOCKER" for f in result["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
