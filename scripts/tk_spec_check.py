#!/usr/bin/env python3
"""Spec checker: a spec has the fixed frame, and code / tests are tied to its acceptance criteria.

WHAT:       `validate SPEC.md` — id heading `# SPEC-<AREA>-<nnn>`, a known `Status:`, every required `##` section, every
            `AC-nn` names a test or command in `code`, no duplicate AC / EC ids.
            `anchors SPEC.md --root DIR` — finds `@spec: SPEC-<AREA>-<nnn>#AC-nn` tags under DIR: a tag naming a
            criterion the spec does not have is an error; a ticked criterion (`- [x]`) with no tag is an error; an
            unticked one with no tag is a warning. Prints JSON.
            `pr --base REF [--pr-body FILE] [--branch NAME] [--root DIR]` — for every spec the change names, gives
            each acceptance criterion a status from the diff and the tags: CODE+TEST, CODE_ONLY, TEST_ONLY or
            UNTOUCHED, with the tag places as evidence; flags a criterion ticked in this change that no test
            carries, and a new tag that points at a criterion the spec does not have. Prints JSON.
WHY:        A spec is the contract the code is judged against. If nothing checks it, it drifts into a description of
            whatever got built. This makes the SDD loop a machine rule (validate + verify-anchor).
RUNS WHEN:  By tk-spec before asking for approval, by tk-build before reporting, by tk-review-intent (`pr`) on a
            change, and in CI if the team wants it.
AFFECTS:    Reads only (`pr` runs read-only git commands). validate / anchors: exit 1 when there is any error.
            pr: exit 1 on a problem; else 2 when a named spec is not found or git failed (not checked is never
            clean); else 0. A criterion the change does not touch, or touches without a test, is not an error.
CAUTION:    Skips .git, node_modules, virtualenvs, build output and binary files. A tag inside the spec itself is not
            counted as an anchor. Headings are matched case-insensitively and must be exactly the names below.
            Criteria are read in three styles: checklist (`- [x] AC-01`), bold checklist (`- [x] **AC-01:**`) and
            the first cell of a table row (`| AC-01 | ... |`, no tick box: ticked is unknown). `pr` compares
            BASE...HEAD (committed changes, like tk_code_standard) but reads tags from the working tree; it never
            runs tests, so whether they pass is always "needs CI or a person"; it skips .md / .rst files and spec
            files when it looks for tags. Tag scope is exact only for Python (ast); other files count as a whole.
            An old wrong tag only warns, so a change is not blocked for a problem it did not add.
CHANGED:    2026-11-21 · v0.3 · new (tests written first)
            2026-11-21 · multi-part ids (SPEC-ABC-DEF-012), found on a multi-part id
            2026-11-21 · ids written as code (`AC-01`) accepted; repeated tag errors printed once
            2026-11-21 · tag ids read as whole numbers (AC-0123 was read as AC-012)
            2026-12-07 · LilCheesy · PR vs spec criteria · `pr` command; bold and table criteria; tag lists
            (`#AC-01, AC-02`) and ranges (`AC-04..AC-07`), found on real specs and tags
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

SECTIONS = ["Context", "Current state", "Agent contract", "Scope", "Behaviour", "Edge cases",
            "Acceptance criteria", "Limits", "Files", "Test plan", "Decisions", "Log"]
STATUSES = {"DRAFT", "WAITING_APPROVAL", "APPROVED", "DONE"}
# ids may have several parts (SPEC-PAY-001, SPEC-ABC-DEF-012)
SPEC_ID = r"SPEC-(?:[A-Z0-9]+-)+\d{3}"
ID = re.compile(rf"^#\s+({SPEC_ID})\b", re.M)
STATUS = re.compile(r"^Status:\s*(\S+)", re.M)
# the id may be written as code (`AC-01`) or bold (`**AC-01:**`); the closing marks are consumed so they never
# count as a test
_ID_MARKS = r"\**`?(AC-\d{2,3})\b`?:?\**"
AC_LINE = re.compile(rf"^\s*-\s*\[( |x|X)\]\s*{_ID_MARKS}(.*)$")
AC_ROW = re.compile(rf"^\s*\|\s*{_ID_MARKS}\s*\|(.*)$")  # first cell of a table row; a table has no tick box
EC_LINE = re.compile(r"^\s*-\s*`?(EC-\d{2,3})\b", re.M)
TAG_START = re.compile(r"@spec:?\s*")
# one item of a tag list: SPEC-X#AC-01 · AC-02 (same spec as before) · AC-04..AC-07 / AC-08..10 (a range);
# \b keeps whole numbers: AC-0123 is not AC-012
TAG_ITEM = re.compile(rf"(?:({SPEC_ID})#)?([A-Z]{{1,3}})-(\d+)\b(?:\s*\.\.\s*(?:[A-Z]{{1,3}}-)?(\d+)\b)?")
TAG_SEP = re.compile(r"\s*,\s*")
MAX_RANGE = 200  # ASSUMED: a longer "range" is a typo, read as its first id only
NAME = re.compile(rf"(?<![A-Za-z0-9])({SPEC_ID})(?!\d)", re.I)  # spec ids in a PR text or branch name
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
DOC_SUFFIXES = {".md", ".markdown", ".rst"}  # documentation, not code: tags there are not evidence
SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
TESTS_PASS = "needs CI or a person"
# (code touched, test touched) -> criterion status
STATUS_OF = {(True, True): "CODE+TEST", (True, False): "CODE_ONLY", (False, True): "TEST_ONLY",
             (False, False): "UNTOUCHED"}


def _criteria_lines(text: str) -> Iterator[Tuple[str, Optional[bool], int, str]]:
    """WHAT:       every acceptance-criterion line of a spec: (id, ticked, line number, rest of the line).
    WHY:          spec STD-002 G5-01: real specs write criteria as a checklist, a bold checklist or a table; reading
                  only the first style missed whole specs.
    RUNS WHEN:    validate(), criteria().
    PARAMS:       text: spec markdown.
    RETURNS:      ticked is True / False for a checklist, None for a table row (no tick box).
    CAUTION:      a table row counts only when its FIRST cell is the id (a file table naming "AC-01..09" later is
                  not a criteria list).
    TEST:         tests/test_spec_check.py::test_criteria_read_in_three_styles
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    for no, line in enumerate(text.splitlines(), 1):
        m = AC_LINE.match(line)
        if m:
            yield m.group(2), m.group(1).lower() == "x", no, m.group(3)
            continue
        m = AC_ROW.match(line)
        if m:
            yield m.group(1), None, no, m.group(2)


def criteria(text: str) -> Dict[str, Dict[str, Any]]:
    """WHAT:       the criteria of a spec in order: id -> {ticked, line} (first listing wins).
    WHY:          one reader for validate, anchors and pr (spec STD-002 G5, owner decision Q11).
    RUNS WHEN:    anchors(), pr_report().
    PARAMS:       text: spec markdown.
    RETURNS:      ordered dict.
    TEST:         tests/test_spec_check.py::test_criteria_read_in_three_styles
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    out: Dict[str, Dict[str, Any]] = {}
    for ac, ticked, no, _rest in _criteria_lines(text):
        out.setdefault(ac, {"ticked": ticked, "line": no})
    return out


def _frame_errors(text: str) -> List[str]:
    """WHAT:       problems with the fixed frame: id heading, known status, every required section.
    WHY:          a spec is the contract the code is judged against; a broken frame hides missing parts.
    RUNS WHEN:    validate().
    PARAMS:       text: spec markdown.
    RETURNS:      error messages (empty = frame is fine).
    TEST:         tests/test_spec_check.py::test_bad_spec_reports_each_problem
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split out of validate() (complexity)"""
    errs: List[str] = []
    if not ID.search(text):
        errs.append("missing id heading: the first heading must be '# SPEC-<AREA>-<nnn>: <title>'")
    st = STATUS.search(text)
    if not st:
        errs.append("missing 'Status:' line")
    elif st.group(1) not in STATUSES:
        errs.append(f"status '{st.group(1)}' is not one of {sorted(STATUSES)}")
    heads = {h.strip().lower() for h in re.findall(r"^##\s+(.+?)\s*$", text, re.M)}
    for s in SECTIONS:
        if s.lower() not in heads:
            errs.append(f"missing section '{s}'")
    return errs


def _id_errors(text: str) -> List[str]:
    """WHAT:       problems with the criteria and edge-case ids: a criterion naming no test, none at all, duplicates.
    WHY:          a criterion without a named test cannot be proven; a duplicate id makes tags ambiguous.
    RUNS WHEN:    validate().
    PARAMS:       text: spec markdown.
    RETURNS:      error messages.
    TEST:         tests/test_spec_check.py::test_bad_spec_reports_each_problem
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split out of validate(); all three criteria styles"""
    errs: List[str] = []
    seen: Dict[str, int] = {}
    for ac, _ticked, _no, rest in _criteria_lines(text):
        seen[ac] = seen.get(ac, 0) + 1
        if "`" not in rest:
            errs.append(f"{ac}: names no test or command (write it in `code`)")
    if not seen:
        errs.append("no acceptance criteria ('- [ ] AC-01 ... (`test_name`)')")
    errs += [f"{ac}: listed more than once" for ac, n in seen.items() if n > 1]
    ecs: Dict[str, int] = {}
    for ec in EC_LINE.findall(text):
        ecs[ec] = ecs.get(ec, 0) + 1
    errs += [f"{ec}: listed more than once" for ec, n in ecs.items() if n > 1]
    return errs


def validate(text: str) -> List[str]:
    """WHAT:       every problem with the frame of one spec (empty list = valid).
    WHY:          the spec-first loop: a spec is checked by machine before anyone approves it.
    RUNS WHEN:    `tk_spec_check.py validate`; tk-spec before asking for approval.
    PARAMS:       text: spec markdown.
    RETURNS:      error messages, frame problems first.
    TEST:         tests/test_spec_check.py::test_bad_spec_reports_each_problem
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split into _frame_errors / _id_errors"""
    return _frame_errors(text) + _id_errors(text)


def _files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            yield Path(dirpath) / f


def _texts(root: Path, skip: Path) -> Iterator[Tuple[str, str]]:
    """WHAT:       (repo-relative path, text) of every readable text file under `root`, except `skip`.
    WHY:          anchors() looks for tags in code and tests, never in the spec itself.
    RUNS WHEN:    anchors().
    PARAMS:       root: folder to walk; skip: the spec file.
    RETURNS:      pairs in sorted path order; binary or unreadable files are left out.
    TEST:         tests/test_spec_check.py::test_anchors_tie_code_to_criteria
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split out of anchors() (complexity)"""
    skip_abs = skip.resolve()
    for f in sorted(_files(root)):
        if f.resolve() == skip_abs:
            continue
        try:
            yield f.relative_to(root).as_posix(), f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable: not code


def _anchor_file(rel: str, body: str, sid: str, crit: Dict[str, bool], anchored: Dict[str, List[str]],
                 errors: List[str]) -> None:
    """WHAT:       records the tags of one file: the file anchors each real criterion it names; a tag naming a
                  criterion the spec lacks is an error, once per file and id.
    WHY:          verify-anchor, per file (split out of anchors() for complexity).
    RUNS WHEN:    anchors(), per file.
    PARAMS:       rel: repo-relative path; body: file text; sid: spec id; crit: id -> ticked; anchored: id -> files
                  (filled in); errors: messages (filled in).
    AFFECTS:      anchored, errors.
    TEST:         tests/test_spec_check.py::test_backticked_ids_and_no_repeated_errors
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split out of anchors(); tag lists and ranges"""
    for ac in [ac for tag_spec, ac in tag_refs(body) if tag_spec == sid and ac.startswith("AC-")]:
        msg = f"{rel}: tag {sid}#{ac} points at a criterion that does not exist"
        if ac not in crit and msg not in errors:  # one line per file and tag, however often it repeats
            errors.append(msg)
        elif ac in crit and rel not in anchored[ac]:
            anchored[ac].append(rel)


def _unanchored(crit: Dict[str, bool], anchored: Dict[str, List[str]]) -> Tuple[List[str], List[str]]:
    """WHAT:       criteria no file carries: ticked ones are errors, unticked ones warnings.
    WHY:          a ticked criterion claims proof; without a tag nothing shows where the proof is.
    RUNS WHEN:    anchors().
    PARAMS:       crit: id -> ticked; anchored: id -> files.
    RETURNS:      (errors, warnings).
    TEST:         tests/test_spec_check.py::test_ticked_criterion_without_anchor_is_an_error
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · split out of anchors() (complexity)"""
    errors: List[str] = []
    warnings: List[str] = []
    for ac, ticked in crit.items():
        if not anchored[ac]:
            (errors if ticked else warnings).append(
                f"{ac}: {'ticked (proven) but ' if ticked else ''}no @spec tag in any file")
    return errors, warnings


def anchors(spec: Path, root: Path) -> Dict[str, Any]:
    """WHAT:       ties `@spec` tags under `root` to the criteria of `spec`.
    WHY:          verify-anchor: a ticked criterion must be carried by some file; a tag must name a real criterion.
    RUNS WHEN:    `tk_spec_check.py anchors`; tk-spec and tk-build before reporting.
    PARAMS:       spec: the spec file; root: folder holding code and tests.
    RETURNS:      {spec, anchored: id -> files, errors, warnings}; an unticked criterion with no tag only warns.
    TEST:         tests/test_spec_check.py::test_anchors_tie_code_to_criteria
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · three criteria styles; tag lists and ranges"""
    text = spec.read_text(encoding="utf-8")
    m = ID.search(text)
    sid = m.group(1) if m else spec.stem
    crit = {ac: c["ticked"] is True for ac, c in criteria(text).items()}
    anchored: Dict[str, List[str]] = {ac: [] for ac in crit}
    errors: List[str] = []
    for rel, body in _texts(root, spec):
        _anchor_file(rel, body, sid, crit, anchored, errors)
    ticked_errors, warnings = _unanchored(crit, anchored)
    return {"spec": sid, "anchored": anchored, "errors": errors + ticked_errors, "warnings": warnings}


def _expand(spec: str, kind: str, start: str, end: Optional[str]) -> List[Tuple[str, str]]:
    """WHAT:       one tag item as (spec, id) pairs; a range AC-04..AC-07 becomes every id in it.
    WHY:          real tags write ranges (spec STD-002 G5-02).
    RUNS WHEN:    tag_refs().
    PARAMS:       spec: spec id; kind: AC / EC / ...; start: first number as written; end: last number as
                  written (None = no range).
    RETURNS:      pairs, ids zero-padded to the width of `start`.
    CAUTION:      a backwards or longer-than-MAX_RANGE range is read as its first id only.
    TEST:         tests/test_spec_check.py::test_tag_lists_ranges_and_edge_cases
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    first = int(start)
    last = int(end) if end is not None else first
    if last < first or last - first > MAX_RANGE:
        last = first
    return [(spec, f"{kind}-{n:0{len(start)}d}") for n in range(first, last + 1)]


def tag_refs(text: str) -> List[Tuple[str, str]]:
    """WHAT:       every (spec id, criterion id) a text tags, in order: `@spec: SPEC-X#AC-01`, lists
                  (`#AC-01, AC-02`, `SPEC-X#AC-01, SPEC-Y#AC-03`), ranges (`AC-04..AC-07`) and any kind (AC, EC, B).
    WHY:          spec STD-002 G5-02: reading only the first id of a list reported tagged criteria as untouched.
    RUNS WHEN:    anchors(), tag_scopes().
    PARAMS:       text: any text (a line or a whole file).
    RETURNS:      list of pairs; a list stops at the first word that is not an id.
    CAUTION:      the first item after `@spec` must name its spec; later items without one reuse the last spec.
    TEST:         tests/test_spec_check.py::test_tag_lists_ranges_and_edge_cases
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    out: List[Tuple[str, str]] = []
    for start in TAG_START.finditer(text):
        pos, spec = start.end(), None
        while True:
            m = TAG_ITEM.match(text, pos)
            if not m or not (m.group(1) or spec):
                break
            spec = m.group(1) or spec
            out += _expand(spec, m.group(2), m.group(3), m.group(4))
            sep = TAG_SEP.match(text, m.end())
            if not sep:
                break
            pos = sep.end()
    return out


def _comment_block_start(lines: List[str], first: int) -> int:
    """WHAT:       first line of the run of comment lines right above line `first` (1-based); `first` if none.
    WHY:          a tag in the comment block right above a def / class belongs to it (spec STD-002 G5-03).
    RUNS WHEN:    _python_scope().
    PARAMS:       lines: file lines; first: the node's first line (decorator included).
    RETURNS:      1-based line number.
    TEST:         tests/test_spec_check.py::test_tag_scope_follows_the_function
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    top = first
    while top > 1 and lines[top - 2].lstrip().startswith("#"):
        top -= 1
    return top


def _python_scope(spans: List[Tuple[int, int, int]], line: int) -> Optional[Tuple[int, int]]:
    """WHAT:       the lines a tag on `line` covers: the def / class whose comment block holds it, else the innermost
                  def / class that contains it; None when neither (module level).
    WHY:          spec STD-002 G5-03: a change elsewhere in the same file must not count as touching the criterion.
    RUNS WHEN:    tag_scopes() for Python files.
    PARAMS:       spans: (comment block start, first line, last line) per def / class; line: the tag line.
    RETURNS:      (first, last) or None.
    TEST:         tests/test_spec_check.py::test_tag_scope_follows_the_function
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    above = [(top, end) for top, first, end in spans if top <= line < first]
    if above:
        return max(above)  # the nearest def / class below the comment
    inside = [(first, end) for _top, first, end in spans if first <= line <= end]
    return max(inside) if inside else None  # innermost = latest start


def _python_spans(text: str, lines: List[str]) -> Optional[List[Tuple[int, int, int]]]:
    """WHAT:       (comment block start, first line, last line) of every def / class, decorators included.
    WHY:          tag_scopes() needs the code a tag belongs to (spec STD-002 G5-03).
    RUNS WHEN:    tag_scopes() for a .py file.
    PARAMS:       text: Python source; lines: the same source split into lines.
    RETURNS:      spans, or None when the source does not parse (the caller then uses the whole file).
    TEST:         tests/test_spec_check.py::test_tag_scope_follows_the_function
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    try:
        nodes = [n for n in ast.walk(ast.parse(text)) if isinstance(n, SCOPE_NODES)]
    except (SyntaxError, ValueError):
        return None
    firsts = [(min([n.lineno] + [d.lineno for d in n.decorator_list]), n) for n in nodes]
    return [(_comment_block_start(lines, f), f, n.end_lineno or n.lineno) for f, n in firsts]


def tag_scopes(text: str, rel: str) -> List[Tuple[str, str, int, int, int, str]]:
    """WHAT:       every tag of a file with the lines it covers: (spec, id, tag line, first line, last line, certainty).
    WHY:          spec STD-002 G5-03: "the change touches this criterion" must mean it changed the code the tag
                  is on, not just any line of the file.
    RUNS WHEN:    pr_report(), once per file holding a tag.
    PARAMS:       text: file content; rel: repo-relative path (its suffix picks the method).
    RETURNS:      Python def / class → SURE; module level, other languages, Python that does not parse → the whole
                  file, SUSPECT.
    CAUTION:      Python only through ast (decorators included); no other language is parsed.
    TEST:         tests/test_spec_check.py::test_tag_scope_follows_the_function
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    lines = text.splitlines()
    whole = (1, max(len(lines), 1))
    spans = _python_spans(text, lines) if rel.endswith(".py") else None
    out = []
    for no, line in enumerate(lines, 1):
        for spec, cid in tag_refs(line):
            scope = _python_scope(spans, no) if spans is not None else None
            first, last = scope or whole
            out.append((spec, cid, no, first, last, "SURE" if scope else "SUSPECT"))
    return out


def _is_test(rel: str) -> bool:
    """WHAT:       whether a repo path is a test file (a `tests` / `test` folder, test_*.py, *_test.py, *.test.*,
                  *.spec.*).
    WHY:          a criterion needs both code and a test (spec STD-002 G5 statuses).
    RUNS WHEN:    pr_report(), per tag.
    PARAMS:       rel: repo-relative path with / separators.
    RETURNS:      True for a test file.
    TEST:         tests/test_spec_check.py::test_pr_gives_each_criterion_a_status
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    parts = rel.split("/")
    name = parts[-1]
    return (bool({"tests", "test"} & set(parts[:-1])) or name.startswith("test_") or name.endswith("_test.py")
            or ".test." in name or ".spec." in name)


def _git(root: Path, *args: str, ok: Tuple[int, ...] = (0,)) -> str:
    """WHAT:       runs one read-only git command in `root` and returns its output.
    WHY:          pr_report() reads the diff, the base version of a spec and the file list from git.
    RUNS WHEN:    pr_report().
    PARAMS:       root: repo folder; args: git arguments; ok: exit codes that are not failures.
    RETURNS:      stdout text.
    AFFECTS:      starts a git process; git only reads (rev-parse, merge-base, diff, ls-files, grep, show).
    RAISES:       RuntimeError when git is missing or fails (pr_report turns it into "not checked", exit 2).
    TEST:         tests/test_spec_check.py::test_pr_errors_win_over_missing_specs_and_cli
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=root, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except OSError as e:
        raise RuntimeError(f"git could not run: {e}") from e
    if r.returncode not in ok:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()[:200]}")
    return r.stdout


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(diff: str) -> Tuple[Dict[str, Set[int]], Dict[str, Set[int]]]:
    """WHAT:       from a `git diff -U0`: per new-side file, the lines the change touched, and the lines it added.
    WHY:          a tag's lines are "touched" when they meet the first set; a tag is new when its line is in the
                  second (spec STD-002 G5-04, G5-05).
    RUNS WHEN:    pr_report().
    PARAMS:       diff: unified diff text with 0 context lines.
    RETURNS:      (touched, added); a hunk that only deletes marks the lines on both sides of the cut as touched.
    CAUTION:      deleted files are left out (nothing on the new side). Git ends the `+++` line with a TAB when the
                  name has a space; it is dropped.
    TEST:         tests/test_spec_check.py::test_pr_gives_each_criterion_a_status,
                  test_diff_paths_with_spaces_lose_the_tab_git_adds
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    touched: Dict[str, Set[int]] = {}
    added: Dict[str, Set[int]] = {}
    cur: Optional[str] = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:].rstrip("	") if line.startswith("+++ b/") else None  # git adds a TAB after a name with a space
            continue
        m = HUNK.match(line)
        if m and cur:
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            lines = set(range(start, start + count)) if count else {max(start, 1), start + 1}
            touched.setdefault(cur, set()).update(lines)
            added.setdefault(cur, set()).update(range(start, start + count))
    return touched, added


def _spec_files(root: Path, tracked: List[str]) -> Tuple[Dict[str, str], List[str]]:
    """WHAT:       spec id -> repo path for every tracked .md file with a `# SPEC-...` heading.
    WHY:          pr_report() must find the spec a change names (spec STD-002 G5 "Tìm file spec").
    RUNS WHEN:    pr_report().
    PARAMS:       root: repo folder; tracked: tracked repo paths.
    RETURNS:      (map, warnings); when two files carry one id the first path (sorted) wins and a warning says so.
    TEST:         tests/test_spec_check.py::test_pr_spec_not_found_is_never_clean_and_specs_are_named_four_ways
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    found: Dict[str, str] = {}
    warnings: List[str] = []
    for rel in sorted(t for t in tracked if t.endswith(".md")):
        try:
            m = ID.search((root / rel).read_text(encoding="utf-8"))
        except (UnicodeDecodeError, OSError):
            continue
        if m and m.group(1) in found:
            warnings.append(f"{m.group(1)}: also in {rel}; using {found[m.group(1)]}")
        elif m:
            found[m.group(1)] = rel
    return found, warnings


def _tag_hits(root: Path, tagged: List[str], specs: Dict[str, str],
              touched: Dict[str, Set[int]], added: Dict[str, Set[int]]) -> List[Dict[str, Any]]:
    """WHAT:       every tag in the given files as a dict: spec, id, file, line, test, touched, new, certainty.
    WHY:          one pass over the tagged files serves naming, statuses and wrong-tag checks (spec STD-002 G5).
    RUNS WHEN:    pr_report().
    PARAMS:       root: repo folder; tagged: paths git grep found "@spec" in; specs: id -> spec path (skipped);
                  touched: changed lines per file; added: added lines per file (both from changed_lines()).
    RETURNS:      list of hits.
    CAUTION:      documentation files (.md, .rst) and spec files are skipped; unreadable files are skipped.
    TEST:         tests/test_spec_check.py::test_pr_gives_each_criterion_a_status
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    spec_paths = set(specs.values())
    hits: List[Dict[str, Any]] = []
    for rel in tagged:
        if rel in spec_paths or Path(rel).suffix.lower() in DOC_SUFFIXES:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        changed = touched.get(rel, set())
        for spec, cid, no, first, last, cert in tag_scopes(text, rel):
            hits.append({"spec": spec, "id": cid, "file": rel, "line": no, "test": _is_test(rel),
                         "touched": any(first <= n <= last for n in changed), "new": no in added.get(rel, set()),
                         "certainty": cert})
    return hits


def _named(pr_body: str, branch: str, hits: List[Dict[str, Any]], touched: Dict[str, Set[int]],
           specs: Dict[str, str]) -> Dict[str, List[str]]:
    """WHAT:       spec id -> how the change names it, in the order pr-body, branch, tag, spec-file.
    WHY:          spec STD-002 G5-06: a change names its spec in its text, its branch, the tagged code it changes or
                  the spec file it edits.
    RUNS WHEN:    pr_report().
    PARAMS:       pr_body: PR description; branch: branch name; hits: _tag_hits(); touched: changed lines;
                  specs: id -> spec path.
    RETURNS:      dict in first-named order.
    TEST:         tests/test_spec_check.py::test_pr_spec_not_found_is_never_clean_and_specs_are_named_four_ways
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    by_path = {path: sid for sid, path in specs.items()}
    sources = [("pr-body", [m.upper() for m in NAME.findall(pr_body)]),
               ("branch", [m.upper() for m in NAME.findall(branch)]),
               ("tag", [h["spec"] for h in hits if h["touched"]]),
               ("spec-file", [by_path[f] for f in touched if f in by_path])]
    named: Dict[str, List[str]] = {}
    for how, ids in sources:
        for sid in ids:
            if how not in named.setdefault(sid, []):
                named[sid].append(how)
    return named


def _certainty(hit: List[Dict[str, Any]]) -> Optional[str]:
    """WHAT:       SURE when any touched tag was tied to its function, SUSPECT when all were whole-file, None when
                  nothing was touched.
    WHY:          a whole-file tag only suggests the criterion was touched (spec STD-002 G5-03).
    RUNS WHEN:    _criterion().
    PARAMS:       hit: the touched tags of one criterion.
    RETURNS:      "SURE" | "SUSPECT" | None.
    TEST:         tests/test_spec_check.py::test_pr_gives_each_criterion_a_status
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    certs = {h["certainty"] for h in hit}
    if not certs:
        return None
    return "SURE" if "SURE" in certs else "SUSPECT"


def _criterion(cid: str, c: Dict[str, Any], was_ticked: bool, hits: List[Dict[str, Any]]) -> Dict[str, Any]:
    """WHAT:       the status of one criterion: CODE+TEST / CODE_ONLY / TEST_ONLY / UNTOUCHED, the tag places
                  that prove it, and TICKED_NO_TEST when this change ticks it and no test anywhere carries it.
    WHY:          spec STD-002 G5-04 / G5-05 (owner decision Q10: untouched or code-only is not an error).
    RUNS WHEN:    _spec_entry(), per criterion.
    PARAMS:       cid: criterion id; c: {ticked, line}; was_ticked: ticked at the merge base; hits: this spec's tags.
    RETURNS:      criterion dict.
    TEST:         tests/test_spec_check.py::test_pr_ticking_without_a_test_or_tagging_a_missing_criterion_fails
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    mine = [h for h in hits if h["id"] == cid]
    hit = [h for h in mine if h["touched"]]
    code = [{"file": h["file"], "line": h["line"]} for h in hit if not h["test"]]
    tests = [{"file": h["file"], "line": h["line"]} for h in hit if h["test"]]
    ticked_here = c["ticked"] is True and not was_ticked
    problems = ["TICKED_NO_TEST"] if ticked_here and not any(h["test"] for h in mine) else []
    return {"id": cid, "line": c["line"], "ticked": c["ticked"], "ticked_in_pr": ticked_here,
            "status": STATUS_OF[(bool(code), bool(tests))], "certainty": _certainty(hit), "code": code,
            "tests": tests, "problems": problems}


def _unknown_tags(mine: List[Dict[str, Any]], crit: Dict[str, Any]) -> List[Dict[str, Any]]:
    """WHAT:       the tags of one spec that name a criterion it does not have, once per place; in_pr = the
                  change added that tag line.
    WHY:          spec STD-002 G5-05: only a wrong tag the change added blocks; an old one only warns.
    RUNS WHEN:    _spec_entry().
    PARAMS:       mine: this spec's tags (_tag_hits shape); crit: the spec's criteria.
    RETURNS:      list of {file, line, id, in_pr}.
    TEST:         tests/test_spec_check.py::test_pr_ticking_without_a_test_or_tagging_a_missing_criterion_fails
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    out: List[Dict[str, Any]] = []
    for h in mine:
        bad = {"file": h["file"], "line": h["line"], "id": h["id"], "in_pr": h["new"]}
        if h["id"].startswith("AC-") and h["id"] not in crit and bad not in out:
            out.append(bad)
    return out


def _spec_entry(root: Path, merge_base: str, sid: str, named_by: List[str], path: Optional[str],
                hits: List[Dict[str, Any]]) -> Dict[str, Any]:
    """WHAT:       the report part of one named spec: its criteria with statuses, touched edge cases, wrong tags.
    WHY:          spec STD-002 G5 (output shape).
    RUNS WHEN:    pr_report(), per named spec.
    PARAMS:       root: repo; merge_base: commit the ticks are compared with; sid: spec id; named_by: how it was
                  named; path: spec file or None when not found; hits: all tags.
    RETURNS:      spec dict (found False and no criteria when the file is missing).
    RAISES:       RuntimeError from git.
    TEST:         tests/test_spec_check.py::test_pr_ticking_without_a_test_or_tagging_a_missing_criterion_fails
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    entry: Dict[str, Any] = {"spec": sid, "path": path, "found": path is not None, "named_by": named_by,
                             "criteria": [], "edge_cases_touched": [], "problems": [], "unknown_tags": [],
                             "warnings": [], "tests_pass": TESTS_PASS}
    if path is None:
        return entry
    crit = criteria((root / path).read_text(encoding="utf-8"))
    old = criteria(_git(root, "show", f"{merge_base}:{path}", ok=(0, 128)))  # 128: new file at the base
    mine = [h for h in hits if h["spec"] == sid]
    entry["criteria"] = [_criterion(cid, c, old.get(cid, {}).get("ticked") is True, mine) for cid, c in crit.items()]
    entry["edge_cases_touched"] = sorted({h["id"] for h in mine if h["id"].startswith("EC-") and h["touched"]})
    entry["unknown_tags"] = _unknown_tags(mine, crit)
    entry["warnings"] = [f"{t['file']}:{t['line']}: old tag {sid}#{t['id']} points at a criterion that does not "
                         "exist" for t in entry["unknown_tags"] if not t["in_pr"]]
    entry["problems"] = _problems(entry["criteria"], entry["unknown_tags"])
    return entry


def _problems(crit: List[Dict[str, Any]], unknown: List[Dict[str, Any]]) -> List[str]:
    """WHAT:       the problem kinds of one spec: those of its criteria, plus UNKNOWN_CRITERION when the change added
                  a tag naming a criterion the spec lacks.
    WHY:          spec STD-002 G5-05 (owner decision Q10: these two are the only blocking kinds).
    RUNS WHEN:    _spec_entry().
    PARAMS:       crit: criterion dicts; unknown: _unknown_tags() result.
    RETURNS:      sorted kinds without repeats.
    TEST:         tests/test_spec_check.py::test_pr_ticking_without_a_test_or_tagging_a_missing_criterion_fails
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    kinds = [k for c in crit for k in c["problems"]]
    kinds += ["UNKNOWN_CRITERION"] if any(t["in_pr"] for t in unknown) else []
    return sorted(set(kinds))


def pr_report(root: Path, base: str, pr_body: str = "", branch: Optional[str] = None) -> Dict[str, Any]:
    """WHAT:       for every spec the change BASE...HEAD names, each criterion's status with evidence (see module
                  docstring); exit_code 1 problem · 2 a named spec not found or git failed · 0 otherwise.
    WHY:          spec STD-002 G5: the "requirement fit" step of tk-review-intent as an algorithm, not a model's
                  judgement; not checked is never reported as clean.
    RUNS WHEN:    `tk_spec_check.py pr`; tests.
    PARAMS:       root: repo folder; base: base ref; pr_body: PR description text; branch: branch name (None = the
                  checked-out branch).
    RETURNS:      report dict {base, merge_base, head, branch, specs, unchecked, warnings, exit_code}.
    AFFECTS:      nothing (read-only git commands).
    TEST:         tests/test_spec_check.py::test_pr_gives_each_criterion_a_status
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    rep: Dict[str, Any] = {"base": base, "merge_base": None, "head": None, "branch": branch, "specs": [],
                           "unchecked": [], "warnings": [], "exit_code": 0}
    try:
        rep["head"] = _git(root, "rev-parse", "HEAD").strip()
        rep["merge_base"] = mb = _git(root, "merge-base", base, "HEAD").strip()
        if branch is None:
            rep["branch"] = branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD").strip()
        touched, added = changed_lines(_git(root, "diff", "--no-color", "--no-ext-diff", "-U0", "-M",
                                            f"{mb}...HEAD"))
        specs, rep["warnings"] = _spec_files(root, _git(root, "ls-files", "-z").split("\0"))
        tagged = [f for f in _git(root, "grep", "-z", "-l", "-I", "-e", "@spec", ok=(0, 1)).split("\0") if f]
        hits = _tag_hits(root, tagged, specs, touched, added)
        for sid, how in _named(pr_body, branch, hits, touched, specs).items():
            rep["specs"].append(_spec_entry(root, mb, sid, how, specs.get(sid), hits))
    except RuntimeError as e:
        rep["unchecked"].append(str(e))
    rep["unchecked"] += [f"{s['spec']}: spec file not found in this repo" for s in rep["specs"] if not s["found"]]
    problems = any(s["problems"] for s in rep["specs"])
    rep["exit_code"] = 1 if problems else 2 if rep["unchecked"] else 0
    return rep


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       the command line: validate, anchors or pr; prints JSON and returns the exit code.
    WHY:          one entry point the skills and CI call.
    RUNS WHEN:    `python tk_spec_check.py <command> ...`.
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      validate / anchors: 1 on any error else 0; pr: the report's exit_code (0 / 1 / 2).
    TEST:         tests/test_spec_check.py::test_cli_exit_codes, test_pr_errors_win_over_missing_specs_and_cli
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · `pr` command"""
    ap = argparse.ArgumentParser(description="Trust Kitchen spec checker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("spec", type=Path)
    a = sub.add_parser("anchors")
    a.add_argument("spec", type=Path)
    a.add_argument("--root", type=Path, default=Path.cwd())
    pr = sub.add_parser("pr", help="criteria status of the change BASE...HEAD")
    pr.add_argument("--base", required=True)
    pr.add_argument("--pr-body", type=Path, help="file with the PR description")
    pr.add_argument("--branch", help="branch name (default: the checked-out branch)")
    pr.add_argument("--root", type=Path, default=Path.cwd())
    args = ap.parse_args(argv)
    if args.cmd == "pr":
        body = args.pr_body.read_text(encoding="utf-8") if args.pr_body else ""
        rep = pr_report(args.root, args.base, body, args.branch)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return rep["exit_code"]
    if args.cmd == "validate":
        errs = validate(args.spec.read_text(encoding="utf-8"))
        print(json.dumps({"spec": str(args.spec), "errors": errs}, indent=2, ensure_ascii=False))
        return 1 if errs else 0
    rep = anchors(args.spec, args.root)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 1 if rep["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
