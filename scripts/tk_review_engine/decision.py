"""Scoring and the verdict decision tree (spec A4.1, A5).

WHAT:       Scores the remaining WARN findings (weight of the rule group × certainty factor) and walks a fixed
            tree of seven questions to one leaf: PASS, NEEDS_HUMAN or BLOCK, each with a reason code. Every
            question asked and its answer is recorded, so the report prints the exact path.
WHY:        Code standard spec A0.3: the verdict is a rule a person can read and test, not a model's opinion.
            Engine errors are asked first, so a broken checker can never come out as PASS.
RUNS WHEN:  engine.review(), last step.
AFFECTS:    Nothing on disk.
CAUTION:    Changing the order of the nodes changes verdicts: every leaf has a test (spec AC-13).
            Weights and the warn threshold are ASSUMED (config) until the history backtest measures them.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Tuple

from .core import BLOCK, SURE, SUSPECT, WARN, Finding

PASS, NEEDS_HUMAN = "PASS", "NEEDS_HUMAN"
EXIT = {PASS: 0, NEEDS_HUMAN: 2, BLOCK: 3}  # same codes as merge_gate.py: 0 merge · 2 person · 3 changes
SHOW_MAX = 5  # findings named per node in the printed path


@dataclass
class Facts:
    """WHAT:       everything the tree looks at.
    WHY:          the tree is a pure function of these facts, so each leaf is easy to test.
    RUNS WHEN:    built by engine.review().
    PARAMS:       findings: rule findings after exceptions; waiver_findings: rule W findings;
                  engine_errors: rules that crashed; unchecked: files no rule family can read;
                  touched: changed paths; config: merged config; groups: rule id → rule group (for weights).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    findings: List[Finding]
    waiver_findings: List[Finding]
    engine_errors: List[str]
    unchecked: List[str]
    touched: List[str]
    config: Dict[str, Any]
    groups: Dict[str, str] = field(default_factory=dict)


def score(findings: List[Finding], config: Dict[str, Any], groups: Dict[str, str]) -> float:
    """WHAT:       Σ weight(group of rule) × factor(certainty) over WARN findings.
    WHY:          spec A5 — many small warnings together deserve a person.
    RUNS WHEN:    decide() node N6; the report prints it.
    PARAMS:       findings: findings after exceptions; config: weights, suspect_factor; groups: rule id → group.
    RETURNS:      the score.
    TEST:         tests/test_code_standard.py::test_leaf_warn_score
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    weights, factor = config["weights"], config["suspect_factor"]
    total = 0.0
    for f in findings:
        if f.severity == WARN:
            total += weights.get(groups.get(f.rule_id, f.rule_id), 1) * (factor if f.certainty == SUSPECT else 1.0)
    return total


def restricted(touched: List[str], config: Dict[str, Any]) -> List[str]:
    """WHAT:       changed paths that match a restricted glob (config restricted_paths).
    WHY:          spec P10 — these need the owner, whatever the rules say.
    RUNS WHEN:    decide() node N5.
    PARAMS:       touched: changed paths; config: restricted_paths.
    RETURNS:      matching paths, sorted.
    TEST:         tests/test_code_standard.py::test_leaf_owner_review_for_restricted_path
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    globs = config.get("restricted_paths") or []
    return sorted(p for p in touched if any(fnmatch.fnmatch(p, g) for g in globs))


def _nodes(facts: Facts) -> List[Tuple[str, str, Callable[[], Tuple[bool, str]], str, str]]:
    """WHAT:       the tree as data: (node id, question, test → (yes, detail), verdict if yes, reason code).
    WHY:          one readable list is the whole policy; the order is the priority.
    RUNS WHEN:    decide().
    PARAMS:       facts: the facts.
    RETURNS:      list of nodes in order; the leaf after the last node is PASS.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    blocks = [f for f in facts.findings if f.severity == BLOCK]
    sure = [f for f in blocks if f.certainty == SURE]
    suspect = [f for f in blocks if f.certainty == SUSPECT]
    bad_waivers = [f for f in facts.waiver_findings if f.severity == BLOCK]
    limited = restricted(facts.touched, facts.config)
    s, limit = score(facts.findings + facts.waiver_findings, facts.config, facts.groups), facts.config["warn_threshold"]
    return [
        ("N0", "did a rule crash?", lambda: (bool(facts.engine_errors), "; ".join(facts.engine_errors)),
         BLOCK, "ENGINE_ERROR"),
        ("N1", "is an exception (tk-allow) refused or expired?", lambda: (bool(bad_waivers), _where(bad_waivers)),
         BLOCK, "BAD_WAIVER"),
        ("N2", "is there a BLOCK finding proven by exact analysis?", lambda: (bool(sure), _where(sure)),
         BLOCK, "RULE_BLOCK"),
        ("N3", "is there a BLOCK finding that is only suspected?", lambda: (bool(suspect), _where(suspect)),
         NEEDS_HUMAN, "SUSPECT_BLOCK"),
        ("N4", "is any changed file not checkable?", lambda: (bool(facts.unchecked), ", ".join(facts.unchecked)),
         NEEDS_HUMAN, "PARTIAL"),
        ("N5", "does the change touch a restricted path?", lambda: (bool(limited), ", ".join(limited)),
         NEEDS_HUMAN, "OWNER_REVIEW"),
        ("N6", f"is the warning score ≥ {limit}?", lambda: (s >= limit, f"score {s:g}"),
         NEEDS_HUMAN, "WARN_SCORE"),
    ]


def _where(findings: List[Finding]) -> str:
    """WHAT:       "RULE@file:line" list for the path detail, at most a handful.
    WHY:          the printed path must say which findings made the decision.
    RUNS WHEN:    _nodes().
    PARAMS:       findings: the findings behind a node.
    RETURNS:      short text.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    shown = [f"{f.rule_id}@{f.file}:{f.line}" for f in findings[:SHOW_MAX]]
    more = len(findings) - len(shown)
    return ", ".join(shown) + (f" (+{more} more)" if more > 0 else "")


def decide(facts: Facts) -> Tuple[str, str, List[Dict[str, str]]]:
    """WHAT:       walks the nodes in order; the first "yes" gives the leaf; all "no" gives PASS.
    WHY:          spec A4.1 — exactly one PASS leaf, reachable only through every check.
    RUNS WHEN:    engine.review(), last step.
    PARAMS:       facts: the facts.
    RETURNS:      (verdict, reason code, path) — path is [{node, question, answer, detail}].
    TEST:         tests/test_code_standard.py::test_leaf_rule_block_path_names_the_finding
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    path: List[Dict[str, str]] = []
    for node, question, test, verdict, code in _nodes(facts):
        yes, detail = test()
        path.append({"node": node, "question": question, "answer": "yes" if yes else "no",
                     "detail": detail if yes else ""})
        if yes:
            return verdict, code, path
    return PASS, "PASS", path
