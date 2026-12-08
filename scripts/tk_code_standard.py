#!/usr/bin/env python3
"""Code standard checker: judges only the new and changed code of a change, explains every finding, and gives one
verdict from a fixed decision tree.

WHAT:       Collects the change (git range, a patch file, or staged changes), the commits and the PR description,
            runs the review engine (scripts/tk_review_engine) and prints the report (text, or JSON with --json).
            Exit 0 PASS · 2 NEEDS_HUMAN · 3 BLOCK — the same codes as merge_gate.py. `--measure` always exits 0
            (report only, for backtesting on history before a rule is allowed to block).
WHY:        Code standard spec: comment blocks, commit messages and PR descriptions are checked by a machine on
            every change, with the algorithm and the evidence printed — "the reason it is wrong" is never a guess.
RUNS WHEN:  `python scripts/tk_code_standard.py --base origin/main [--pr-body body.md]` in CI on pull requests,
            `--staged` before a commit, `--diff x.patch --root dir` in tests and self-checks.
AFFECTS:    Runs read-only git commands. Prints the report. Writes nothing.
CAUTION:    Bad arguments or an unreadable config exit 3 (BLOCK, ENGINE_ERROR): a checker that cannot run never
            reports PASS.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tk_review_engine import engine, report  # noqa: E402 — needs the path above
from tk_review_engine.config import load_config  # noqa: E402
from tk_review_engine.core import Commit, Context  # noqa: E402

EXIT_BLOCK = 3  # merge_gate.py: CHANGES_REQUESTED
FIELD, RECORD = "\x1f", "\x1e"  # unit / record separators: never appear in commit text
GIT_TIMEOUT_S = 60  # seconds per git command; a hung git is an engine error, not a pass
LOG_FIELDS = 5  # sha, author, date, parents, message
JSON_INDENT = 2  # spaces per level in --json output
ALIAS_ENV = "TK_AUTHOR_ALIAS"  # JSON {git author: name written in CHANGED}; kept out of the public repo


def git(root: Path, *args: str) -> str:
    """WHAT:       runs one read-only git command in root and returns its stdout (UTF-8).
    WHY:          every git call goes through one place with an argument list (no shell) and a timeout.
    RUNS WHEN:    collect_git(), author_lookup().
    PARAMS:       root: repository root; args: git arguments.
    RETURNS:      stdout text.
    RAISES:       CalledProcessError when git fails; TimeoutExpired after GIT_TIMEOUT_S — main() turns both into
                  ENGINE_ERROR.
    AFFECTS:      Starts a git process; reads the repository only.
    SECURITY:     argument list, no shell; arguments come from the command line of the person or CI running it.
    CAUTION:      Read-only commands only; never call a git command that writes from here.
    TEST:         tests/test_code_standard.py::test_cli_git_range_on_a_real_repo
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=GIT_TIMEOUT_S, check=True)
    return r.stdout


def current_branch(root: Path, a: argparse.Namespace) -> Optional[str]:
    """WHAT:       the checked-out branch name, or None when judging a diff file (no repository state).
    WHY:          spec M8 / M9 need the branch; kept apart so build() stays under the complexity limit (spec C7).
    RUNS WHEN:    build().
    PARAMS:       root: repo root; a: parsed options.
    RETURNS:      branch name or None.
    SECURITY:     read-only git command, argument list, no shell.
    TEST:         tests/test_code_standard.py::test_cli_git_range_on_a_real_repo
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    if a.diff:
        return None
    return git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() or None


def collect_git(root: Path, base: str) -> Tuple[str, List[Commit]]:
    """WHAT:       the diff of base...HEAD and the commits of base..HEAD with their touched files.
    WHY:          the change a PR proposes is exactly what the merge base to HEAD added.
    RUNS WHEN:    main() with --base.
    PARAMS:       root: repository root; base: base ref, e.g. origin/main.
    RETURNS:      (diff text, commits oldest first).
    TEST:         tests/test_code_standard.py::test_cli_git_range_on_a_real_repo
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    diff = git(root, "-c", "core.quotepath=off", "diff", "--no-color", "--no-ext-diff", "-M", f"{base}...HEAD")
    log = git(root, "log", "--reverse", f"--format=%H{FIELD}%an{FIELD}%aI{FIELD}%P{FIELD}%B{RECORD}",
              f"{base}..HEAD")
    commits = []
    for rec in filter(str.strip, log.split(RECORD)):
        parts = rec.strip("\n").split(FIELD)
        if len(parts) != LOG_FIELDS:
            continue
        sha, author, date, parents, msg = parts
        subject, _, body = msg.strip().partition("\n")
        files = git(root, "show", "--name-only", "--format=", sha).split()
        commits.append(Commit(sha, author, date[:len("YYYY-MM-DD")], subject, body.strip(), files,
                              len(parents.split())))
    return diff, commits


def author_lookup(root: Path, base: Optional[str], fallback: Tuple[str, str]) -> Callable[[str], Tuple[str, str]]:
    """WHAT:       a function path → (author, ISO date) of the last commit in the range that touched path, or the
                  fallback (configured user, today) for staged / patch runs.
    WHY:          spec field 9 — CHANGED is compared with the commit that actually made the change.
    RUNS WHEN:    main(); the returned function runs in rule DOC-CHANGED.
    PARAMS:       root: repository root; base: base ref or None; fallback: (name, date) when git has no answer.
    RETURNS:      the lookup function.
    TEST:         tests/test_code_standard.py::test_cli_git_range_on_a_real_repo
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    def lookup(path: str) -> Tuple[str, str]:
        if base is None:
            return fallback
        out = git(root, "log", "-1", f"--format=%an{FIELD}%aI", f"{base}..HEAD", "--", path).strip()
        return tuple(out.split(FIELD)) if FIELD in out else fallback  # type: ignore[return-value]
    return lookup


def blame_lookup(root: Path, fallback: Tuple[str, str]) -> Callable[[str, int, int], Tuple[str, str]]:
    """WHAT:       a function (path, first line, last line) → (author, ISO date) of the NEWEST of those lines by
                  `git blame`; uncommitted lines, or a file git cannot blame, give the fallback (who runs, today).
    WHY:          spec field 9 — a block's CHANGED must match when THAT block changed; one date per file wrongly flags
                  untouched blocks of a file edited later in a multi-day change (found 01/12/2026).
    RUNS WHEN:    build(); the returned function runs in rule DOC-CHANGED, once per judged block.
    PARAMS:       root: repository root; fallback: (name, date) when git has no committed answer.
    RETURNS:      the lookup function (results cached per call arguments).
    CAUTION:      Read-only `git blame --line-porcelain`; a git error for one file gives the fallback, never a crash.
    TEST:         tests/test_doc_changed_blame.py::test_cli_blame_lookup_on_a_real_repo
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    cache: Dict[Tuple[str, int, int], Tuple[str, str]] = {}

    def lookup(path: str, start: int, end: int) -> Tuple[str, str]:
        key = (path, start, end)
        if key not in cache:
            cache[key] = _newest_line(root, path, start, end, fallback)
        return cache[key]
    return lookup


def _newest_line(root: Path, path: str, start: int, end: int, fallback: Tuple[str, str]) -> Tuple[str, str]:
    """WHAT:       (author, date) of the newest committed line in start..end, or the fallback when any line is not
                  committed yet (that line is today's change) or git fails.
    WHY:          keeps blame_lookup() small; one git call per block.
    RUNS WHEN:    blame_lookup().
    PARAMS:       root: repository root; path: repo-relative path; start: first line (1-based); end: last line
                  (1-based, inclusive); fallback: (name, date).
    RETURNS:      (author, YYYY-MM-DD).
    TEST:         tests/test_doc_changed_blame.py::test_cli_blame_lookup_on_a_real_repo
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    try:
        out = git(root, "blame", "--line-porcelain", "-L", f"{start},{end}", "--", path)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return fallback
    best, author = -1, ""
    for line in out.splitlines():
        if line.startswith("author ") and not line.startswith("author-"):
            author = line[len("author "):]
        elif line.startswith("author-time "):
            if author == "Not Committed Yet":
                return fallback
            stamp = int(line.split()[1])
            if stamp > best:
                best, newest = stamp, author
    if best < 0:
        return fallback
    return newest, dt.datetime.fromtimestamp(best, dt.timezone.utc).date().isoformat()


def env_aliases(raw: str) -> Dict[str, str]:
    """WHAT:       the author alias map from the TK_AUTHOR_ALIAS variable ({} when unset).
    WHY:          spec field 9 compares CHANGED with the git author; a public repo must not name the author, so the
                  map lives in a CI variable or the maintainer's environment.
    RUNS WHEN:    build().
    PARAMS:       raw: the variable's value, JSON object of strings (untrusted text).
    RETURNS:      the map.
    RAISES:       ValueError when the value is not a JSON object of strings (main() reports ENGINE_ERROR).
    TEST:         tests/test_code_standard.py::test_cli_author_alias_from_environment
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    data = json.loads(raw) if raw.strip() else {}
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ValueError(f"{ALIAS_ENV} must be a JSON object of strings")
    return data


def parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    """WHAT:       command-line options.
    WHY:          one source change, three ways to give it (range, patch, staged).
    RUNS WHEN:    main().
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      the parsed namespace.
    TEST:         tests/test_code_standard.py::test_cli_exit_codes_and_measure_mode
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen code standard checker")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--base", help="git base ref; checks base...HEAD and its commits")
    src.add_argument("--diff", help="unified diff file (new file versions are read from --root)")
    src.add_argument("--staged", action="store_true", help="check `git diff --cached` (pre-commit)")
    ap.add_argument("--root", default=".", help="repository root (default: current folder)")
    ap.add_argument("--config", help="standard.json (default: <root>/.trust-kitchen/standard.json if present)")
    ap.add_argument("--pr-body", help="file with the pull request description; implies a PR review")
    ap.add_argument("--author", help="author name for --diff / --staged runs (default: git config user.name)")
    ap.add_argument("--today", help="run date YYYY-MM-DD (default: today; fixed in tests)")
    ap.add_argument("--json", action="store_true", help="print the JSON report")
    ap.add_argument("--measure", action="store_true", help="report only, always exit 0 (backtesting)")
    ap.add_argument("--list-rules", action="store_true", help="print every rule with its algorithm and exit")
    return ap.parse_args(argv)


def _git_user(root: Path) -> str:
    """WHAT:       the git user.name of this machine, or "" when none is set.
    WHY:          spec STD-002 G2-05 (owner decision Q37): the name only dates lines not yet committed; a clean CI
                  runner has no user.name, and that must not turn a check into an ENGINE_ERROR.
    RUNS WHEN:    build(), for --base and --staged runs without --author.
    PARAMS:       root: repository root.
    RETURNS:      the name, or "" (uncommitted lines then get no expected author).
    TEST:         tests/test_secret_rules.py::test_missing_git_user_name_does_not_stop_the_check
    CHANGED:      2026-12-08 · LilCheesy · secret patterns · new"""
    try:
        return git(root, "config", "user.name").strip()
    except subprocess.CalledProcessError:  # `git config` exits 1 when the key is unset
        return ""


def build(a: argparse.Namespace) -> Tuple[str, Context]:
    """WHAT:       reads config, change, commits and PR body into (diff text, context).
    WHY:          keeps main() a short sequence; everything that can fail on input happens here.
    RUNS WHEN:    main().
    PARAMS:       a: parsed options.
    RETURNS:      (diff text, run context).
    RAISES:       OSError, ValueError, CalledProcessError, TimeoutExpired — main() reports them as ENGINE_ERROR.
    SECURITY:     reads TK_AUTHOR_ALIAS (names, not secrets) and never prints it.
    TEST:         tests/test_code_standard.py::test_cli_exit_codes_and_measure_mode
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 2 · edit: per-block dates through git blame
                  2026-12-03 · LilCheesy · code standard phase 3c · edit: current branch for M8 / M9
                  2026-12-08 · LilCheesy · secret patterns · edit: author from _git_user (spec STD-002 G2-05)"""
    root = Path(a.root).resolve()
    cfg_path = Path(a.config) if a.config else root / ".trust-kitchen" / "standard.json"
    config = load_config(cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else "")
    config["author_alias"] = {**config["author_alias"], **env_aliases(os.environ.get(ALIAS_ENV, ""))}
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    commits: List[Commit] = []
    if a.base:
        diff, commits = collect_git(root, a.base)
    elif a.staged:
        diff = git(root, "diff", "--cached", "--no-color", "--no-ext-diff", "-M")
    else:
        diff = Path(a.diff).read_text(encoding="utf-8") if a.diff else ""
    author = a.author or (_git_user(root) if not a.diff else "")
    body = Path(a.pr_body).read_text(encoding="utf-8") if a.pr_body else None
    ctx = Context(root, config, commits, body, a.pr_body is not None, today,
                  author_lookup(root, a.base, (author, today.isoformat())),
                  blame=blame_lookup(root, (author, today.isoformat())),
                  branch=current_branch(root, a))
    return diff, ctx


def _list_rules() -> int:
    """WHAT:       prints every rule: id, version, severity, certainty, title, algorithm and its standard / ASVS ids.
    WHY:          spec STD-002 G7-03: an auditor reads which weakness (CWE) and requirement (ASVS) each rule covers
                  without opening the code; kept out of main() so main stays under the complexity limit (spec C7).
    RUNS WHEN:    `tk_code_standard.py --list-rules`.
    RETURNS:      0.
    AFFECTS:      stdout only.
    TEST:         tests/test_code_standard.py::test_cli_list_rules,
                  tests/test_standards_map.py::test_list_rules_prints_the_asvs_ids
    CHANGED:      2026-12-08 · LilCheesy · CWE and ASVS ids · new (moved out of main, ASVS ids added)"""
    file_rules, change_rules = engine.all_rules(load_config(""))
    for r in file_rules + change_rules:
        ids = ([r.standard] if r.standard else []) + [f"ASVS {x}" for x in r.asvs]
        ref = f" [{'; '.join(ids)}]" if ids else ""
        print(f"{r.id:<13} v{r.version} {r.severity:<5} {r.certainty:<7} {r.title} — {r.algorithm}{ref}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       runs the checker and prints the report; returns the exit code of the verdict.
    WHY:          the CLI contract for CI and hooks (see module docstring).
    RUNS WHEN:    `python scripts/tk_code_standard.py ...`.
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      0 PASS · 2 NEEDS_HUMAN · 3 BLOCK (or engine error) · 0 always with --measure.
    TEST:         tests/test_code_standard.py::test_cli_exit_codes_and_measure_mode
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-03 · LilCheesy · code standard phase 3b · edit: --list-rules prints the rule's standard
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: --list-rules moved to _list_rules (spec STD-002 G7)"""
    a = parse_args(argv)
    if a.list_rules:
        return _list_rules()
    try:
        diff, ctx = build(a)
        rep = engine.review(diff, ctx)
    except (OSError, ValueError, subprocess.SubprocessError) as e:  # cannot run = cannot pass; reported below
        print(f"tk_code_standard: ENGINE_ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 0 if a.measure else EXIT_BLOCK
    print(json.dumps(rep, indent=JSON_INDENT, ensure_ascii=False) if a.json else report.to_text(rep),
          end="\n" if a.json else "")
    return 0 if a.measure else rep["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
