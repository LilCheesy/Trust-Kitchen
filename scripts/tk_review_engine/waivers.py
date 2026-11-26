"""In-place exceptions: `tk-allow: <rule> — <reason> (<person>, until YYYY-MM-DD)`.

WHAT:       Finds every tk-allow comment in the changed files, judges each one with a fixed decision tree (spec A4.3)
            and removes the findings a valid exception covers (same line or the line below). Invalid exceptions,
            and exceptions for rules that cannot be waived, become BLOCK findings; unused ones become WARN.
WHY:        Code standard spec W: strict rules need a visible, expiring way out, or people route around them.
RUNS WHEN:  engine.review(), after all rules ran.
AFFECTS:    Nothing on disk.
CAUTION:    An exception never covers another file or another rule. Expiry is checked against the run date.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .core import BLOCK, WARN, ChangedFile, Context, Evidence, Finding

ALLOW = re.compile(r"(?:#|//)\s*tk-allow:\s*(?P<rest>.*)$")  # only inside a code comment
SHAPE = re.compile(r"^(?P<rule>[A-Z][A-Z0-9-]*)\s*[—–-]+\s*(?P<reason>.+?)\s*"
                   r"\((?P<person>[^,()]+),\s*(?:until|hết hạn)\s*(?P<until>[^)]+)\)\s*$")
MIN_REASON_WORDS = 3  # ASSUMED: "because reasons" is not a reason
RULE_VERSION = "1.0.0"
SHAPE_STEP = "shape `<rule> — <reason> (<person>, until YYYY-MM-DD)`"


@dataclass
class Waiver:
    """WHAT:       one tk-allow comment and the outcome of the decision tree for it.
    WHY:          the report lists every exception with the tree path that accepted or refused it.
    RUNS WHEN:    built by collect().
    PARAMS:       file, line: where it is written; text: the comment; rule: rule id or "";
                  valid: accepted by the tree; path: tree steps taken; problem: why refused ("" when valid).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    file: str
    line: int
    text: str
    rule: str
    valid: bool
    path: List[str]
    problem: str


def judge(text: str, known_rules: Dict[str, bool], today: dt.date) -> Tuple[bool, str, List[str], str]:
    """WHAT:       runs the waiver decision tree on one comment: shape → rule exists → rule waivable → reason →
                  person → date valid → not expired.
    WHY:          spec A4.3 — the same question order every time, and the step that failed is printed.
    RUNS WHEN:    collect(), once per tk-allow comment.
    PARAMS:       text: what follows `tk-allow:`; known_rules: rule id → waivable; today: run date.
    RETURNS:      (valid, rule id or "", path of steps, problem or "").
    TEST:         tests/test_code_standard.py::test_bad_waiver_blocks_and_says_which_step
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    m = SHAPE.match(text.strip())
    if m is None:
        return False, "", [f"{SHAPE_STEP}: no"], f"tk-allow refused at step '{SHAPE_STEP}'"
    rule, until = m.group("rule"), _date(m.group("until"))
    steps = [
        (SHAPE_STEP, True),
        ("rule exists", rule in known_rules),
        ("rule may be waived", known_rules.get(rule, False)),
        (f"reason ≥ {MIN_REASON_WORDS} words", len(m.group("reason").split()) >= MIN_REASON_WORDS),
        ("person named", bool(m.group("person").strip())),
        ("expiry is a YYYY-MM-DD date", until is not None),
        (f"not expired on {today}", until is not None and until >= today),
    ]
    path: List[str] = []
    for label, ok in steps:
        path.append(f"{label}: {'yes' if ok else 'no'}")
        if not ok:
            return False, rule, path, f"tk-allow refused at step '{label}'"
    return True, rule, path, ""


def _date(text: str) -> Optional[dt.date]:
    """WHAT:       a YYYY-MM-DD date, or None when the text is not one.
    WHY:          a typo in an expiry must refuse the exception, not crash the run.
    RUNS WHEN:    judge().
    PARAMS:       text: the expiry as written.
    RETURNS:      date or None.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    try:
        return dt.date.fromisoformat(text.strip())
    except ValueError:  # not a date: the caller refuses the exception and says why
        return None


def collect(files: List[ChangedFile], known_rules: Dict[str, bool], today: dt.date) -> List[Waiver]:
    """WHAT:       every tk-allow comment in the changed files, judged.
    WHY:          spec W — exceptions are data the report shows. Only code comments count (`#` or `//`), never
                  prose or docs, so documentation can show the syntax without creating an exception.
    RUNS WHEN:    apply().
    PARAMS:       files: changed files with text; known_rules: rule id → waivable; today: run date.
    RETURNS:      list of Waiver in file / line order.
    TEST:         tests/test_code_standard.py::test_valid_waiver_suppresses_and_is_listed
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    out = []
    for f in (x for x in files if x.kind != "docs"):
        for no, line in enumerate(f.lines, 1):
            m = ALLOW.search(line)
            if m:
                valid, rule, path, problem = judge(m.group("rest"), known_rules, today)
                out.append(Waiver(f.path, no, line.strip(), rule, valid, path, problem))
    return out


def apply(findings: List[Finding], files: List[ChangedFile], known_rules: Dict[str, bool],
          ctx: Context) -> Tuple[List[Finding], List[Waiver], List[Finding]]:
    """WHAT:       removes findings covered by a valid exception; turns refused exceptions into BLOCK findings and
                  unused valid ones into WARN findings (rule W).
    WHY:          spec W + A4.1 N1 — a bad exception blocks; an unused one is noise to clean up.
    RUNS WHEN:    engine.review(), after rules.
    PARAMS:       findings: all rule findings; files: changed files; known_rules: rule id → waivable; ctx: run date.
    RETURNS:      (remaining findings, all waivers, waiver findings).
    TEST:         tests/test_code_standard.py::test_valid_waiver_suppresses_and_is_listed
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    waivers = collect(files, known_rules, ctx.today)
    covered, used = _covered(findings, waivers)
    remaining = [f for f in findings if id(f) not in covered]
    extra = [_finding(w, BLOCK, w.problem, "fix the tk-allow comment or fix the code") for w in waivers if not w.valid]
    extra += [_finding(w, WARN, f"tk-allow for {w.rule} covers no finding", "remove the stale tk-allow")
              for w in waivers if w.valid and (w.file, w.line) not in used]
    return remaining, waivers, extra


def _covered(findings: List[Finding], waivers: List[Waiver]) -> Tuple[set, set]:
    """WHAT:       which findings a valid exception covers (same rule, same file, its line or the next one), and
                  which exceptions covered something.
    WHY:          an exception is precise: one rule, one place.
    RUNS WHEN:    apply().
    PARAMS:       findings: rule findings; waivers: judged exceptions.
    RETURNS:      (ids of covered findings, {(file, line)} of used exceptions).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    covered, used = set(), set()
    for w in (x for x in waivers if x.valid):
        for f in findings:
            if f.rule_id == w.rule and f.file == w.file and f.line in (w.line, w.line + 1):
                covered.add(id(f))
                used.add((w.file, w.line))
    return covered, used


def _finding(w: Waiver, severity: str, why: str, fix: str) -> Finding:
    """WHAT:       a rule-W finding for one exception, with the tree path as evidence.
    WHY:          spec A6 — even a refused exception explains itself.
    RUNS WHEN:    apply().
    PARAMS:       w: the exception; severity: BLOCK or WARN; why: reason; fix: remedy.
    RETURNS:      the finding.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    ev = [Evidence(1, w.file, w.line, w.text, "DECL")]
    ev += [Evidence(no, w.file, w.line, step, "PASS_THROUGH") for no, step in enumerate(w.path, len(ev) + 1)]
    return Finding("W", RULE_VERSION, severity, "SURE", w.file, w.line, tuple(ev), why, fix)
