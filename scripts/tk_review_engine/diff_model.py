"""Unified diff parser: which lines each file gained or lost, in new-file line numbers.

WHAT:       Reads `git diff` output (any context size, renames, new and deleted files) into FileDiff records.
WHY:        Code standard spec AC-02: only new or changed code is judged, so the engine must know exact line numbers.
RUNS WHEN:  engine.load_files(), once per run.
AFFECTS:    Nothing on disk.
CAUTION:    A state machine over lines, O(n). Binary patches have no hunks: they come out with no added lines and
            status "binary" so the engine can report them as not checked.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

HUNK = re.compile(r"^@@ -(?P<old>\d+)(?:,(?P<old_n>\d+))? \+(?P<new>\d+)(?:,(?P<new_n>\d+))? @@")
OLD_HDR, NEW_HDR, RENAME_TO = "--- ", "+++ ", "rename to "
DEV_NULL = "/dev/null"


@dataclass
class FileDiff:
    """WHAT:       the change to one file.
    WHY:          the parser's output, turned into ChangedFile by the engine.
    RUNS WHEN:    built by parse_diff().
    PARAMS:       path: new path (old path for deletions); old_path: path before; status: added | modified |
                  deleted | renamed | binary; added: {new line number: text}; removed: removed texts.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    path: str
    old_path: Optional[str] = None
    status: str = "modified"
    added: Dict[int, str] = field(default_factory=dict)
    removed: List[str] = field(default_factory=list)


def _strip_prefix(p: str) -> str:
    """WHAT:       `a/x.py` / `b/x.py` → `x.py`; `/dev/null` stays.
    WHY:          git prefixes paths in diff headers.
    RUNS WHEN:    parse_diff() on `---` / `+++` lines.
    PARAMS:       p: the path as written in the header.
    RETURNS:      the repo-relative path.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    p = p.strip().split("\t")[0]
    for prefix in ("a/", "b/"):
        if p.startswith(prefix):
            return p[len(prefix):]
    return p


def _header(cur: FileDiff, line: str) -> None:
    """WHAT:       applies one file-header line (`---`, `+++`, `new file`, `deleted file`, `rename`, `Binary`) to cur.
    WHY:          keeps parse_diff() small; headers decide path and status.
    RUNS WHEN:    parse_diff(), on every non-hunk line of a file section.
    PARAMS:       cur: the file being built (changed in place); line: the header line.
    AFFECTS:      cur.path, cur.old_path, cur.status.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if line.startswith(OLD_HDR):
        old = line[len(OLD_HDR):]
        cur.old_path = None if old.strip() == DEV_NULL else _strip_prefix(old)
    elif line.startswith(NEW_HDR):
        new = line[len(NEW_HDR):].strip()
        if new == DEV_NULL:
            cur.status = "deleted"
        else:
            cur.path = _strip_prefix(new)
    elif line.startswith("new file"):
        cur.status = "added"
    elif line.startswith("deleted file"):
        cur.status = "deleted"
    elif line.startswith(RENAME_TO):
        cur.status, cur.path = "renamed", line[len(RENAME_TO):].strip()
    elif line.startswith("Binary files"):
        cur.status = "binary"


def parse_diff(text: str) -> List[FileDiff]:
    """WHAT:       parses a unified diff into one FileDiff per file.
    WHY:          spec AC-02 — exact new line numbers of every added line.
    RUNS WHEN:    engine.load_files().
    PARAMS:       text: the whole diff (`git diff` output or a .patch file).
    RETURNS:      list of FileDiff in diff order.
    CAUTION:      Lines inside a hunk are counted by the hunk header sizes, so a removed line that looks like
                  `--- x` is never taken for a header.
    TEST:         tests/test_code_standard.py::test_diff_parser_edge_cases
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    files: List[FileDiff] = []
    cur: Optional[FileDiff] = None
    new_no = old_left = new_left = 0
    for line in text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            cur = FileDiff(path=parts[1].strip() if len(parts) > 1 else "")
            files.append(cur)
            old_left = new_left = 0
            continue
        if cur is None:
            continue
        if old_left > 0 or new_left > 0:
            new_no, old_left, new_left = _hunk_line(cur, line, new_no, old_left, new_left)
            continue
        m = HUNK.match(line)
        if m:
            old_left = int(m.group("old_n") or 1)
            new_left = int(m.group("new_n") or 1)
            new_no = int(m.group("new"))
        else:
            _header(cur, line)
    return files


def _hunk_line(cur: FileDiff, line: str, new_no: int, old_left: int, new_left: int) -> tuple:
    """WHAT:       consumes one line inside a hunk and moves the counters.
    WHY:          keeps parse_diff() under the complexity limit; the counters are the state machine.
    RUNS WHEN:    parse_diff(), for lines inside a hunk.
    PARAMS:       cur: file being built; line: the hunk line; new_no: next new line number;
                  old_left: old-side lines still expected; new_left: new-side lines still expected.
    RETURNS:      (new_no, old_left, new_left) after this line.
    AFFECTS:      cur.added, cur.removed.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    tag, body = line[:1], line[1:]
    if tag == "+":
        cur.added[new_no] = body
        return new_no + 1, old_left, new_left - 1
    if tag == "-":
        cur.removed.append(body)
        return new_no, old_left - 1, new_left
    if tag == "\\":  # "\ No newline at end of file" belongs to the previous line
        return new_no, old_left, new_left
    return new_no + 1, old_left - 1, new_left - 1
