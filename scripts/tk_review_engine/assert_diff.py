"""Assertion diff: what a change did to the assertions, skips and test functions of a test file.

WHAT:       strength(stmt) ranks an assert (== 3 > in 2 > is not None 1 > bare truth 0); diff_asserts(removed,
            added) returns the assertions lost, the ones made weaker (paired by their subject), new skip / xfail
            markers and removed test functions.
WHY:        Code standard spec A2 AssertDiff and rule T2 ("test bị nới"): a green suite after loosening a test proves
            nothing, so loosening is caught by an algorithm, not by a reviewer's attention.
RUNS WHEN:  rules_change.LoosenedTest, once per changed or deleted test file.
AFFECTS:    Nothing on disk.
CAUTION:    Works on diff lines, one statement per line: a multi-line assert counts once, by its first line.
            Pairing for "weaker" uses the source text of the asserted subject (left operand, or the whole
            expression for a bare assert). Ranks are the spec's order; anything else ranks like a bare assert.
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

EQ, IN, NOT_NONE, TRUTH = 3, 2, 1, 0
SKIP = re.compile(r"@pytest\.mark\.(skip|skipif|xfail)\b|\bpytest\.(skip|xfail)\(|@unittest\.skip|\.skipTest\(")
TEST_DEF = re.compile(r"^\s*(async\s+)?def\s+(test\w*)\s*\(")


def _stmt(line: str) -> Optional[ast.stmt]:
    """WHAT:       the single statement written on a line, or None when the line is not a whole statement.
    WHY:          diff lines are fragments; only whole assert lines can be ranked.
    RUNS WHEN:    diff_asserts().
    PARAMS:       line: one diff line without its +/- tag.
    RETURNS:      the statement or None.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    try:
        body = ast.parse(line.strip()).body
    except SyntaxError:
        return None
    return body[0] if len(body) == 1 else None


def strength(s: ast.stmt) -> int:
    """WHAT:       rank of an assert statement: == / is 3, in 2, is not None 1, anything else 0.
    WHY:          spec A3b T2 — the strength order that decides "weaker".
    RUNS WHEN:    diff_asserts(), tests.
    PARAMS:       s: an ast.Assert.
    RETURNS:      the rank.
    TEST:         tests/test_review_rules_phase1.py::test_assert_strength_order
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    t = getattr(s, "test", None)
    if not isinstance(t, ast.Compare) or len(t.ops) != 1:
        return TRUTH
    op, right = t.ops[0], t.comparators[0]
    if isinstance(op, ast.IsNot) and isinstance(right, ast.Constant) and right.value is None:
        return NOT_NONE
    if isinstance(op, (ast.In, ast.NotIn)):
        return IN
    return EQ if isinstance(op, (ast.Eq, ast.Is)) else TRUTH


def subject(s: ast.stmt) -> str:
    """WHAT:       what an assert is about: the left operand of a comparison, else the whole tested expression.
    WHY:          `assert f() == 3` and `assert f() is not None` are about the same subject `f()`.
    RUNS WHEN:    diff_asserts().
    PARAMS:       s: an ast.Assert.
    RETURNS:      source text of the subject.
    TEST:         tests/test_review_rules_phase1.py::test_t2_lost_weaker_skip_and_deleted
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    t = getattr(s, "test", None)
    if isinstance(t, ast.Compare):
        if isinstance(t.ops[0], (ast.In, ast.NotIn)):
            return ast.unparse(t.comparators[0])
        return ast.unparse(t.left)
    return ast.unparse(t) if t is not None else ""


@dataclass
class AssertDelta:
    """WHAT:       what a test-file change did to its checks.
    WHY:          one result object the rule turns into findings.
    RUNS WHEN:    built by diff_asserts().
    PARAMS:       lost: asserts removed minus asserts added (> 0 = checks lost); removed_asserts / added_asserts:
                  the texts; weaker: (old, new) text pairs about the same subject; skips: (new line, text) of new
                  skip / xfail markers; removed_tests: names of test functions removed and not re-added.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    lost: int = 0
    removed_asserts: List[str] = field(default_factory=list)
    added_asserts: List[str] = field(default_factory=list)
    weaker: List[Tuple[str, str]] = field(default_factory=list)
    skips: List[Tuple[int, str]] = field(default_factory=list)
    removed_tests: List[str] = field(default_factory=list)


def _asserts(lines: Iterable[str]) -> Dict[str, Tuple[int, str]]:
    """WHAT:       {subject: (strength, text)} of the whole-line asserts among `lines` (strongest kept per subject).
    WHY:          pairing removed and added asserts by subject.
    RUNS WHEN:    diff_asserts().
    PARAMS:       lines: iterable of line texts.
    RETURNS:      the map.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    out: Dict[str, Tuple[int, str]] = {}
    for line in lines:
        s = _stmt(line)
        if isinstance(s, ast.Assert):
            key, rank = subject(s), strength(s)
            if key not in out or rank > out[key][0]:
                out[key] = (rank, line.strip())
    return out


def diff_asserts(removed: List[str], added: Dict[int, str], now_text: str) -> AssertDelta:
    """WHAT:       compares removed and added lines of one test file.
    WHY:          spec T2.
    RUNS WHEN:    rules_change.LoosenedTest.
    PARAMS:       removed: removed line texts; added: {new line: text}; now_text: the file after the change ("" when
                  the file was deleted).
    RETURNS:      the AssertDelta.
    TEST:         tests/test_review_rules_phase1.py::test_t2_lost_weaker_skip_and_deleted
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    d = AssertDelta()
    d.removed_asserts = [ln.strip() for ln in removed if ln.strip().startswith("assert")]
    d.added_asserts = [ln.strip() for ln in added.values() if ln.strip().startswith("assert")]
    d.lost = len(d.removed_asserts) - len(d.added_asserts)
    old, new = _asserts(removed), _asserts(added.values())
    d.weaker = [(old[k][1], new[k][1]) for k in sorted(old) if k in new and new[k][0] < old[k][0]]
    d.skips = [(no, t.strip()) for no, t in sorted(added.items()) if SKIP.search(t)]
    still = {m.group(2) for m in map(TEST_DEF.match, now_text.splitlines()) if m}
    gone = [m.group(2) for m in map(TEST_DEF.match, removed) if m]
    d.removed_tests = sorted(set(gone) - still)
    return d
