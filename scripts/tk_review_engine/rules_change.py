"""Change rules N3 and T2: no forbidden files in the change, and no loosened tests.

WHAT:       N3 — every file the diff adds or changes is checked against forbidden path globs (bytecode, caches,
            dependency folders), secret env files, a size limit and "generated" markers. T2 — every changed or
            deleted test file goes through the assertion diff: assertions lost, assertions made weaker, new
            skip / xfail markers, removed test functions, deleted test files.
WHY:        Code standard spec N3 ("already seen": 58 bytecode files committed) and T2 ("test bị nới": a green suite
            after loosening proves nothing), A3b, AC-17.
RUNS WHEN:  engine.review(), once per change.
AFFECTS:    Reads file sizes / first lines under ctx.root. Writes nothing.
CAUTION:    `.env.example` / `.sample` / `.template` / `.dist` are allowed. T2 may be waived only with tk-allow
            (reason + owner + date) on the changed line — the spec's "PR gives the reason and a reviewer agrees".
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import List

from .assert_diff import AssertDelta, diff_asserts
from .core import BLOCK, SURE, ChangedFile, Context, Evidence, Finding
from .diff_model import FileDiff
from .rules_text import ChangeRule

ENV_FILE = re.compile(r"^\.env(\.(?!example$|sample$|template$|dist$)[\w.-]+)?$")
GENERATED = re.compile(r"@generated|DO NOT EDIT", re.I)
HEAD_LINES = 5  # generated markers sit in the first lines of a file


class ForbiddenFile(ChangeRule):
    """WHAT:       rule N3 (see module docstring).
    WHY:          spec N3.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    id = "N3"
    group = "N"
    severity = BLOCK
    certainty = SURE
    algorithm = "path glob + env-file pattern + size + generated marker per changed file"
    title = "no bytecode, caches, dependency folders, env files, huge or generated files in a commit"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        for d in ctx.diff_files:
            if d.status == "deleted":
                continue
            why = self._reason(ctx, d.path)
            if why:
                ev = [Evidence(1, d.path, 0, f"{d.status}: {d.path}", "SOURCE")]
                out.append(self.make(d.path, 0, ev, why,
                                     "Remove the file from the change and add its pattern to .gitignore; keep secrets "
                                     "in a local env file and big data outside git."))
        return out

    def _reason(self, ctx: Context, path: str) -> str:
        """WHAT:       why a path is forbidden, or "" when it is fine.
        WHY:          one ordered list of checks, first match wins.
        RUNS WHEN:    detect_change(), per added / changed file.
        PARAMS:       ctx: run context; path: repo-relative path.
        RETURNS:      the reason text.
        TEST:         tests/test_review_rules_phase1.py::test_n3_bytecode_env_and_big_files_block
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        cfg = ctx.config
        if any(fnmatch.fnmatch(path, g) for g in cfg["forbidden_paths"]):
            return f"`{path}` is a build / cache / dependency artefact: it bloats history and differs per machine."
        if ENV_FILE.match(Path(path).name):
            return f"`{path}` is an environment file: it usually holds secrets and must never be committed."
        p = Path(ctx.root) / path
        if p.is_file() and p.stat().st_size > cfg["max_file_bytes"]:
            return f"`{path}` is {p.stat().st_size} bytes, above the {cfg['max_file_bytes']} byte limit for git."
        head = p.read_text(encoding="utf-8", errors="replace").splitlines()[:HEAD_LINES] if p.is_file() else []
        if any(GENERATED.search(h) for h in head):
            return f"`{path}` says it is generated: commit the generator and its input, not its output."
        return ""


class LoosenedTest(ChangeRule):
    """WHAT:       rule T2 (see module docstring).
    WHY:          spec T2.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    id = "T2"
    group = "T"
    severity = BLOCK
    certainty = SURE
    algorithm = "assertion diff: lost / weaker asserts, new skip or xfail, removed tests"
    title = "tests are not loosened: no lost or weaker assertions, no new skips, no deleted tests"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        for d in ctx.diff_files:
            if not ChangedFile(d.path, d.status, {}, []).is_test or not d.path.endswith(".py"):
                continue
            if d.status == "deleted":
                out.append(self._at(d.path, 0, f"deleted test file {d.path}",
                                    f"Test file `{d.path}` is deleted: its checks no longer run."))
                continue
            p = Path(ctx.root) / d.path
            now = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
            out += self._file(d, diff_asserts(d.removed, d.added, now))
        return out

    def _file(self, d: FileDiff, delta: AssertDelta) -> List[Finding]:
        """WHAT:       findings for one changed test file from its AssertDelta.
        WHY:          one finding per kind of loosening, each with the lines as evidence.
        RUNS WHEN:    detect_change().
        PARAMS:       d: the FileDiff; delta: its AssertDelta.
        RETURNS:      findings.
        TEST:         tests/test_review_rules_phase1.py::test_t2_lost_weaker_skip_and_deleted
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        out: List[Finding] = []
        if delta.lost > 0:
            out.append(self._at(d.path, 0, "; ".join(delta.removed_asserts)[:300],
                                f"{delta.lost} assertions removed from `{d.path}` and not replaced: the tests check "
                                f"less than before."))
        for old, new in delta.weaker:
            out.append(self._at(d.path, 0, f"{old}  →  {new}",
                                f"Assertion made weaker in `{d.path}`: `{old}` became `{new}`."))
        for line, text in delta.skips:
            out.append(self._at(d.path, line, text, f"New skip / xfail in `{d.path}` line {line}: the test stops "
                                                    f"proving anything while staying green."))
        for name in delta.removed_tests:
            out.append(self._at(d.path, 0, f"def {name}(…) removed",
                                f"Test `{name}` removed from `{d.path}`: its behaviour is no longer checked."))
        return out

    def _at(self, path: str, line: int, code: str, why: str) -> Finding:
        """WHAT:       a T2 finding with one evidence step.
        WHY:          every kind of loosening shares one evidence shape and one fix text (spec A6).
        RUNS WHEN:    detect_change(), _file().
        PARAMS:       path: repo-relative file; line: 1-based line (0 = whole file); code: quoted evidence; why: harm.
        RETURNS:      the finding.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        return self.make(path, line, [Evidence(1, path, line, code, "SOURCE")], why,
                         "Keep the original check (or a stronger one); if the behaviour really changed, change the "
                         "assertion to the new exact value and say why in the PR, with an owner's tk-allow.")


CHANGE_RULES = [ForbiddenFile, LoosenedTest]
