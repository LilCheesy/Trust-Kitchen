#!/usr/bin/env python3
"""Re-review after a new push: what to read again, and how the old findings compare to the new ones.

WHAT:       `scope --last SHA --head REF --base REF` — when the reviewed commit is an ancestor of the new head, the
            files changed since it that belong to the change (a base-branch merge brings files that are left out);
            otherwise a full review with the reason (history rewritten, or the commit is not in this clone). Renames
            and deletions since the review are listed.
            `compare --old old.json --new new.json --last --head --base` — matches old and new findings by rule,
            file (following renames) and the code on their line (not the line number): STILL_OPEN, NEW, FIXED, and
            CARRIED for findings in files nobody read again. Prints JSON with one summary line.
WHY:        Code standard spec STD-002 G6 (approved 07/12/2026): a new push must not make the model reviewers read
            the whole change again, and "fixed / still open / new" must be decided by an algorithm, not by a model.
RUNS WHEN:  tk-review-pr on a pull request that was reviewed before (step 1 scope, step 10 compare).
AFFECTS:    Reads only: read-only git commands and the two JSON files. Exit 0 printed · 2 bad input or git failure.
CAUTION:    The deterministic layer (code standard, tk_scan, spec check) always runs on the whole change (owner
            decision Q16), so a deterministic finding that is not found again is FIXED even outside the scope.
            CARRIED findings keep their severity and still count for the merge gate (Q17): they are not re-checked,
            not proven again. A finding on line 0 or on a line that cannot be read is matched by its evidence text.
CHANGED:    2026-12-07 · LilCheesy · incremental re-review · new
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EXIT_OK, EXIT_INPUT = 0, 2
DETERMINISTIC = "deterministic"  # `source` of findings the deterministic layer re-checks on every run
SHORT_SHA = 7  # characters of a commit id shown in the summary line
NOT_FOUND, REMOVED, NOT_RECHECKED = "not found again", "file removed", "not re-checked"


def _git(root: Path, *args: str, ok: Tuple[int, ...] = (0,)) -> Tuple[int, str]:
    """WHAT:       runs one read-only git command and returns (exit code, stdout).
    WHY:          scope() and compare() read history and file contents from git.
    RUNS WHEN:    scope(), _line_text().
    PARAMS:       root: repo folder; args: git arguments; ok: exit codes that are answers, not failures.
    RETURNS:      (exit code, stdout text).
    AFFECTS:      starts a git process; git only reads (cat-file, merge-base, rev-parse, diff, show).
    RAISES:       RuntimeError when git is missing or fails (main turns it into exit 2).
    TEST:         tests/test_rereview.py::test_cli_writes_json_and_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=root, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except OSError as e:
        raise RuntimeError(f"git could not run: {e}") from e
    if r.returncode not in ok:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()[:200]}")
    return r.returncode, r.stdout


def _names(root: Path, rng: str) -> List[str]:
    """WHAT:       new-side paths changed in a commit range (renames followed).
    WHY:          the files of the change (`base...head`) and of the new push (`last..head`).
    RUNS WHEN:    scope().
    PARAMS:       root: repo; rng: a git revision range.
    RETURNS:      paths; deleted files are left out.
    RAISES:       RuntimeError from git.
    TEST:         tests/test_rereview.py::test_scope_is_the_files_changed_since_the_review_without_base_merges
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    out = _git(root, "diff", "--name-only", "--diff-filter=d", "-M", rng)[1]
    return [p for p in out.splitlines() if p]


def _moves(root: Path, rng: str) -> Tuple[Dict[str, str], List[str]]:
    """WHAT:       renames {old: new} and deleted paths in a commit range.
    WHY:          old findings must follow a renamed file, and a removed file fixes its findings (spec G6-03).
    RUNS WHEN:    scope().
    PARAMS:       root: repo; rng: `last..head`.
    RETURNS:      (renamed, deleted sorted).
    RAISES:       RuntimeError from git.
    TEST:         tests/test_rereview.py::test_scope_records_renames_and_deletions
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    renamed: Dict[str, str] = {}
    deleted: List[str] = []
    for row in _git(root, "diff", "--name-status", "-M", rng)[1].splitlines():
        parts = row.split("\t")
        if parts[0].startswith("R") and len(parts) == 3:
            renamed[parts[1]] = parts[2]
        elif parts[0] == "D":
            deleted.append(parts[1])
    return renamed, sorted(deleted)


def _full_reason(root: Path, last: str, head: str) -> Optional[str]:
    """WHAT:       why the new head cannot be compared with the reviewed commit, or None when it can.
    WHY:          owner decision Q18: after a rebase / force-push the review is done again in full, with the reason.
    RUNS WHEN:    scope().
    PARAMS:       root: repo; last: reviewed commit; head: new head sha.
    RETURNS:      reason text or None.
    RAISES:       RuntimeError from git.
    TEST:         tests/test_rereview.py::test_scope_is_full_after_a_rebase_or_an_unknown_commit
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    if _git(root, "cat-file", "-e", f"{last}^{{commit}}", ok=(0, 1, 128))[0] != 0:
        return f"reviewed commit {last[:SHORT_SHA]} is not in this clone: full review"
    if _git(root, "merge-base", "--is-ancestor", last, head, ok=(0, 1))[0] != 0:
        return f"reviewed commit {last[:SHORT_SHA]} is not an ancestor of the head (rebase or force-push): full review"
    return None


def scope(root: Path, last: str, head: str, base: str) -> Dict[str, Any]:
    """WHAT:       what the model reviewers must read again after a push (see module docstring).
    WHY:          spec STD-002 G6-01 … G6-03.
    RUNS WHEN:    `tk_rereview.py scope`; compare() callers pass its result.
    PARAMS:       root: repo; last: commit of the previous review; head: new head ref; base: base branch ref.
    RETURNS:      {mode INCREMENTAL | FULL, reason, last, head, base, files, skipped_base_only, renamed, deleted}.
    RAISES:       RuntimeError from git (bad ref, not a repo).
    TEST:         tests/test_rereview.py::test_scope_is_the_files_changed_since_the_review_without_base_merges
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    head_sha = _git(root, "rev-parse", "--verify", f"{head}^{{commit}}")[1].strip()
    pr_files = _names(root, f"{base}...{head_sha}")
    sc: Dict[str, Any] = {"mode": "FULL", "reason": _full_reason(root, last, head_sha), "last": last,
                          "head": head_sha, "base": base, "files": pr_files, "skipped_base_only": [],
                          "renamed": {}, "deleted": []}
    if sc["reason"]:
        return sc
    since = _names(root, f"{last}..{head_sha}")
    sc["renamed"], sc["deleted"] = _moves(root, f"{last}..{head_sha}")
    sc.update(mode="INCREMENTAL", files=sorted(set(since) & set(pr_files)),
              skipped_base_only=sorted(set(since) - set(pr_files)),
              reason="head unchanged since the review" if not since else f"{len(since)} file(s) changed since review")
    return sc


def _line_text(root: Path, sha: str, path: str, line: int, cache: Dict[Tuple[str, str], List[str]]) -> Optional[str]:
    """WHAT:       the stripped text of line `line` of `path` at commit `sha`; None for line 0 or unreadable.
    WHY:          findings are matched by the code they point at, so a line shift is not "fixed + new" (G6-04).
    RUNS WHEN:    _key(), per finding.
    PARAMS:       root: repo; sha: commit; path: repo path at that commit; line: 1-based line or 0;
                  cache: (sha, path) -> lines, filled in.
    RETURNS:      text or None.
    AFFECTS:      cache.
    TEST:         tests/test_rereview.py::test_compare_follows_code_not_line_numbers
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    if line <= 0:
        return None
    if (sha, path) not in cache:
        code, text = _git(root, "show", f"{sha}:{path}", ok=(0, 128))
        cache[(sha, path)] = text.splitlines() if code == 0 else []
    lines = cache[(sha, path)]
    return lines[line - 1].strip() if line <= len(lines) else None


def _key(f: Dict[str, Any], path: str, text: Optional[str]) -> str:
    """WHAT:       the identity of a finding: sha256 of category/rule, path and the code text (or the evidence).
    WHY:          same rule on the same code in the same file is the same finding wherever the line moved.
    RUNS WHEN:    compare(), per finding.
    PARAMS:       f: finding (schema/finding.schema.json); path: its path at the head; text: its line text or None.
    RETURNS:      64 hex characters.
    TEST:         tests/test_rereview.py::test_compare_follows_code_not_line_numbers
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    body = text if text is not None else " ".join(str(f["evidence"]).split())
    return hashlib.sha256("\0".join([f"{f['category']}/{f['rule']}", path, body]).encode("utf-8")).hexdigest()


def _old_status(f: Dict[str, Any], path: str, sc: Dict[str, Any], matched: bool) -> Tuple[str, str]:
    """WHAT:       the status of one old finding: STILL_OPEN, FIXED (with reason) or CARRIED.
    WHY:          spec STD-002 G6 table "Trạng thái finding cũ" (owner decisions Q16, Q17).
    RUNS WHEN:    compare(), per old finding.
    PARAMS:       f: old finding; path: its path at the head; sc: scope(); matched: found again in the new run.
    RETURNS:      (status, reason).
    TEST:         tests/test_rereview.py::test_compare_after_rename_delete_and_full_review
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    if f["file"] in sc["deleted"] and f["file"] not in sc["renamed"]:
        return "FIXED", REMOVED
    if matched:
        return "STILL_OPEN", ""
    rechecked = sc["mode"] == "FULL" or path in sc["files"] or f.get("source") == DETERMINISTIC
    return ("FIXED", NOT_FOUND) if rechecked else ("CARRIED", NOT_RECHECKED)


def _new_keys(new: List[Dict[str, Any]], sc: Dict[str, Any], root: Path,
              cache: Dict[Tuple[str, str], List[str]]) -> Dict[str, List[int]]:
    """WHAT:       key -> indexes of the new findings carrying it.
    WHY:          old findings are matched against these, one new finding per old one.
    RUNS WHEN:    compare().
    PARAMS:       new: new findings; sc: scope(); root: repo; cache: line cache for _line_text().
    RETURNS:      dict of index lists.
    AFFECTS:      cache.
    TEST:         tests/test_rereview.py::test_compare_follows_code_not_line_numbers
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    keys: Dict[str, List[int]] = defaultdict(list)
    for i, f in enumerate(new):
        keys[_key(f, f["file"], _line_text(root, sc["head"], f["file"], int(f["line"]), cache))].append(i)
    return keys


def compare(old: List[Dict[str, Any]], new: List[Dict[str, Any]], sc: Dict[str, Any], root: Path) -> Dict[str, Any]:
    """WHAT:       old findings (at sc.last) against new findings (at sc.head): findings for the merge gate
                  (STILL_OPEN, NEW, CARRIED), fixed ones apart, counts and one summary line.
    WHY:          spec STD-002 G6-04 / G6-05: step 10 of tk-review-pr decided by an algorithm.
    RUNS WHEN:    `tk_rereview.py compare`; tests.
    PARAMS:       old: findings of the previous review; new: findings of this run; sc: scope() result;
                  root: repo.
    RETURNS:      {mode, findings, fixed, counts, summary}.
    RAISES:       KeyError / TypeError / ValueError on malformed findings; RuntimeError from git.
    TEST:         tests/test_rereview.py::test_compare_follows_code_not_line_numbers
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    cache: Dict[Tuple[str, str], List[str]] = {}
    free = _new_keys(new, sc, root, cache)
    status = {i: "NEW" for i in range(len(new))}
    carried, fixed = [], []
    for f in old:
        path = sc["renamed"].get(f["file"], f["file"])
        key = _key(f, path, _line_text(root, sc["last"], f["file"], int(f["line"]), cache))
        st, reason = _old_status(f, path, sc, bool(free.get(key)))
        if st == "STILL_OPEN":
            status[free[key].pop(0)] = st
        elif st == "CARRIED":
            carried.append(dict(f, status=st, carried_from=sc["last"], reason=reason))
        else:
            fixed.append(dict(f, status=st, reason=reason))
    findings = [dict(f, status=status[i]) for i, f in enumerate(new)] + carried
    counts = {"fixed": len(fixed), "still_open": sum(s == "STILL_OPEN" for s in status.values()),
              "new": sum(s == "NEW" for s in status.values()), "carried": len(carried)}
    return {"mode": sc["mode"], "findings": findings, "fixed": fixed, "counts": counts, "summary": _summary(sc, counts)}


def _summary(sc: Dict[str, Any], counts: Dict[str, int]) -> str:
    """WHAT:       the one line tk-review-pr puts at the top of a re-review.
    WHY:          the reader sees at once what changed since the last review (step 10).
    RUNS WHEN:    compare().
    PARAMS:       sc: scope(); counts: status counts.
    RETURNS:      text.
    TEST:         tests/test_rereview.py::test_compare_follows_code_not_line_numbers
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    line = (f"Since last review ({sc['last'][:SHORT_SHA]}): fixed {counts['fixed']} · still open "
            f"{counts['still_open']} · new {counts['new']} · carried {counts['carried']} (not re-checked)")
    return line if sc["mode"] == "INCREMENTAL" else f"{line} — {sc['reason']}"


def _findings(path: str) -> List[Dict[str, Any]]:
    """WHAT:       the findings list of a `{"findings": [...]}` file.
    WHY:          both inputs of compare use the tk-review findings.json shape.
    RUNS WHEN:    main().
    PARAMS:       path: file path.
    RETURNS:      list of finding dicts.
    RAISES:       OSError (unreadable), ValueError (not JSON or wrong shape).
    TEST:         tests/test_rereview.py::test_cli_writes_json_and_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"{path}: expected {{\"findings\": [...]}}")
    return data["findings"]


def parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    """WHAT:       command-line options of scope and compare.
    WHY:          the CLI contract in the module docstring.
    RUNS WHEN:    main().
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      parsed namespace.
    TEST:         tests/test_rereview.py::test_cli_writes_json_and_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen re-review after a new push")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scope", "compare"):
        p = sub.add_parser(name)
        p.add_argument("--last", required=True, help="commit of the previous review")
        p.add_argument("--head", default="HEAD")
        p.add_argument("--base", required=True, help="base branch ref")
        p.add_argument("--root", type=Path, default=Path.cwd())
        if name == "compare":
            p.add_argument("--old", required=True, help="findings.json of the previous review")
            p.add_argument("--new", required=True, help="findings.json of this run")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       runs scope or compare and prints the JSON result.
    WHY:          one entry point for tk-review-pr and CI.
    RUNS WHEN:    `python tk_rereview.py scope|compare ...`.
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      0 printed · 2 bad input or git failure (message on stderr, nothing on stdout).
    RAISES:       nothing to the caller: input and git errors become exit 2.
    TEST:         tests/test_rereview.py::test_cli_writes_json_and_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · incremental re-review · new"""
    a = parse_args(argv)
    try:
        sc = scope(a.root, a.last, a.head, a.base)
        out = sc if a.cmd == "scope" else compare(_findings(a.old), _findings(a.new), sc, a.root)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:  # nothing half-printed: caller sees 2
        print(f"tk_rereview: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_INPUT
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
