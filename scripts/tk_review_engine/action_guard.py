"""Action guard (spec A8): pre- and post-conditions of commit, push and merge — checks the action, not only the review.

WHAT:       check(action, facts, config) → GuardResult(allowed, reasons, checks) before an action; verify(action, facts,
            config) after it. Actions: commit, push, merge. Facts are plain values the caller collects (git / GitHub);
            the guard decides by fixed rules and names every check it ran.
WHY:        Code standard spec A0.8 / A8 + AC-18: "anyone can cheat, insiders and agents included" — push without the
            owner's approval word, a commit with a tool trace or onto a protected branch, and a merge reviewed by its own
            author must be refused. P6 (reviewer ≠ author), P7 (up to date, no conflict), P10 (owner approves restricted
            paths) need the live PR state, so they live here, not in the diff rules.
RUNS WHEN:  hooks / CI / the review-PR worker, around each action; tests.
AFFECTS:    nothing (pure).
CAUTION:    The guard is only as good as its facts: the caller must read them from git / GitHub, not from the actor's
            own words. Approval words are config (approval_words); matching is exact, case-insensitive.
CHANGED:    2026-12-03 · LilCheesy · code standard phase 3c · new
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Tuple

Check = Tuple[str, bool, str]  # (name, ok, detail)


@dataclass
class GuardResult:
    """WHAT:       outcome of a guard: allowed only when every check is ok; reasons = details of the failed checks.
    WHY:          spec A8 — every refusal says which condition failed.
    RUNS WHEN:    returned by check() / verify().
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    allowed: bool
    reasons: List[str]
    checks: List[Dict[str, Any]] = field(default_factory=list)


def _result(checks: List[Check]) -> GuardResult:
    """WHAT:       folds named checks into a GuardResult.
    WHY:          spec A8 — one shape for every action's outcome.
    RUNS WHEN:    check(), verify().
    PARAMS:       checks: (name, ok, detail) list.
    RETURNS:      GuardResult (allowed only when every check is ok).
    TEST:         tests/test_review_rules_phase3c.py::test_guard_merge_p6_p7_p10_and_ci_on_the_same_commit
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    return GuardResult(all(ok for _, ok, _ in checks), [d for _, ok, d in checks if not ok],
                       [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks])


def _commit_pre(f: Dict[str, Any], cfg: Dict[str, Any]) -> List[Check]:
    """WHAT:       commit pre-conditions: no tool trace in the message (M3), branch not protected (M8), no forbidden
                   staged paths (N3).
    WHY:          spec A8 row "commit".
    RUNS WHEN:    check("commit", …).
    PARAMS:       f: {message, branch, staged}; cfg: merged config.
    RETURNS:      named checks.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_commit_refuses_tool_trace_protected_branch_and_forbidden_files
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    msg = str(f.get("message") or "")
    trace = next((p for p in cfg["tool_trace_patterns"] if re.search(p, msg)), None)
    bad = [p for p in f.get("staged") or [] if any(fnmatch.fnmatch(p, g) for g in cfg["forbidden_paths"])]
    return [("M3 no tool trace", trace is None, "commit message carries a tool / generator trace"),
            ("M8 not a protected branch", f.get("branch") not in cfg["protected_branches"],
             f"branch {f.get('branch')} is protected: work on a branch and open a PR"),
            ("N3 no forbidden files", not bad, f"forbidden files staged: {', '.join(bad[:5])}")]


def _push_pre(f: Dict[str, Any], cfg: Dict[str, Any]) -> List[Check]:
    """WHAT:       push pre-conditions: the owner's approval word, target not protected, no force without approval.
    WHY:          spec A8 row "push" + AC-18 ("push khi chưa có chữ duyệt" is refused).
    RUNS WHEN:    check("push", …).
    PARAMS:       f: {approval, target, force, force_approved?}; cfg: merged config.
    RETURNS:      named checks.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_push_needs_the_owners_word_and_no_force
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    approved = str(f.get("approval") or "").strip().lower() in {w.lower() for w in cfg["approval_words"]}
    return [("owner approved the push", approved, "no approval word from the owner for this push"),
            ("target not protected", f.get("target") not in cfg["protected_branches"],
             f"pushing straight to protected branch {f.get('target')}"),
            ("no force without approval", not f.get("force") or bool(f.get("force_approved")),
             "force push without a separate approval")]


def _merge_pre(f: Dict[str, Any], cfg: Dict[str, Any]) -> List[Check]:
    """WHAT:       merge pre-conditions: verdict PASS; P6 an approver who is not the author; P7 up to date and no
                   conflicts; P10 owner approval when restricted paths changed; CI green on the head commit.
    WHY:          spec A8 row "merge", P6, P7, P10 + AC-18 ("merge khi người duyệt = tác giả" is refused).
    RUNS WHEN:    check("merge", …).
    PARAMS:       f: {verdict, author, approvers, up_to_date, conflicts, changed, owner_approved, head_sha,
                  ci_green_sha}; cfg: merged config.
    RETURNS:      named checks.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_merge_p6_p7_p10_and_ci_on_the_same_commit
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    others = [a for a in f.get("approvers") or [] if a != f.get("author")]
    restricted = [p for p in f.get("changed") or [] if any(fnmatch.fnmatch(p, g) for g in cfg["restricted_paths"])]
    return [("review verdict PASS", f.get("verdict") == "PASS", f"review verdict is {f.get('verdict')}"),
            ("P6 approved by someone other than the author", bool(others), "no approval from anyone but the author"),
            ("P7 up to date with the target", bool(f.get("up_to_date")), "branch is behind its target"),
            ("P7 no conflicts", not f.get("conflicts"), "branch has merge conflicts"),
            ("P10 owner approved restricted paths", not restricted or bool(f.get("owner_approved")),
             f"restricted paths changed without the owner's approval: {', '.join(restricted[:5])}"),
            ("CI green on the head commit", bool(f.get("head_sha")) and f.get("ci_green_sha") == f.get("head_sha"),
             "CI is not green on the commit being merged")]


def _commit_post(f: Dict[str, Any], cfg: Dict[str, Any]) -> List[Check]:
    """WHAT:       commit post-condition: the committed file set equals the reported set.
    WHY:          spec A8 "git show --stat HEAD = the files reported" — nothing slipped in, nothing missing.
    RUNS WHEN:    verify("commit", …).
    PARAMS:       f: {reported, committed} file lists; cfg: merged config (unused, same signature as the others).
    RETURNS:      named checks.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_commit_refuses_tool_trace_protected_branch_and_forbidden_files
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    rep, got = set(f.get("reported") or []), set(f.get("committed") or [])
    return [("committed = reported", rep == got, f"not reported: {sorted(got - rep)[:5]}; missing: {sorted(rep - got)[:5]}")]


def _push_post(f: Dict[str, Any], cfg: Dict[str, Any]) -> List[Check]:
    """WHAT:       push post-condition: the remote branch hash equals the local hash.
    WHY:          spec A8 row "push" — a push that did not land must not be reported as done.
    RUNS WHEN:    verify("push", …).
    PARAMS:       f: {local_sha, remote_sha}; cfg: merged config (unused, same signature as the others).
    RETURNS:      named checks.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_push_needs_the_owners_word_and_no_force
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    same = bool(f.get("local_sha")) and f.get("local_sha") == f.get("remote_sha")
    return [("remote = local", same, f"remote is {f.get('remote_sha')}, local is {f.get('local_sha')}")]


PRE: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], List[Check]]] = {
    "commit": _commit_pre, "push": _push_pre, "merge": _merge_pre}
POST: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], List[Check]]] = {
    "commit": _commit_post, "push": _push_post}


def check(action: str, facts: Dict[str, Any], config: Dict[str, Any]) -> GuardResult:
    """WHAT:       pre-conditions of an action; an unknown action is refused.
    WHY:          spec A8 — fail closed: what the guard does not know, it does not allow.
    RUNS WHEN:    before commit / push / merge.
    PARAMS:       action: commit | push | merge; facts: values read from git / GitHub; config: merged config.
    RETURNS:      GuardResult.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_merge_p6_p7_p10_and_ci_on_the_same_commit
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    rule = PRE.get(action)
    return _result(rule(facts, config)) if rule else GuardResult(False, [f"unknown action {action!r}"])


def verify(action: str, facts: Dict[str, Any], config: Dict[str, Any]) -> GuardResult:
    """WHAT:       post-conditions of an action (commit, push); an action without post-conditions is allowed.
    WHY:          spec A8 — a failed post-condition is reported at once and the work goes back a step.
    RUNS WHEN:    right after commit / push.
    PARAMS:       action: commit | push (others have no post-conditions); facts: values read after the action;
                  config: merged config.
    RETURNS:      GuardResult.
    TEST:         tests/test_review_rules_phase3c.py::test_guard_push_needs_the_owners_word_and_no_force
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    rule = POST.get(action)
    return _result(rule(facts, config)) if rule else GuardResult(True, [])
