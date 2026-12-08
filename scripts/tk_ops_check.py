#!/usr/bin/env python3
"""Operations gate: runbooks and postmortems are checked by rule, so they work at 3 a.m. and teach afterwards.

WHAT:       Reads runbooks (H1 "# Runbook ...") and postmortems (H1 "# Postmortem ...") - by default
            docs/runbooks/*.md and docs/postmortems/*.md - and reports every RB-* / PM-* rule broken. Runbook: owner,
            last-verified date and review cadence (stale when overdue), the seven sections, every numbered step with
            a command has "Expect:" and "If it fails:", a destructive command has a "Dry run:" in its step.
            Postmortem: the six sections, a timeline of at least two time-stamped entries in order, "Evidence:" under
            every root cause, an action table with owner, due date and ticket on every row, and no blame wording.
WHY:        Code standard spec STD-002 G10b (approved 08/12/2026; Q52: blame wording blocks). A runbook missing its
            fallback fails the responder when they need it most; a postmortem without evidence or owners changes
            nothing.
RUNS WHEN:  tk-runbook and tk-postmortem, before a runbook is published or a postmortem is closed:
            `python .trust-kitchen/scripts/tk_ops_check.py [--root .] [--json] [files...]`.
AFFECTS:    Reads files. Prints the report; exit 0 PASS · 1 BLOCK · 2 nothing checked (no runbook or postmortem).
CAUTION:    PM-BLAME matches wording ("human error", "fault of", "caused by @person" ...), not intent: a blaming
            sentence in other words passes, a quoted phrase in a lesson about blame is reported. RB-DESTRUCTIVE
            knows a closed list (SQL drop / truncate / delete, rm -rf, kubectl delete / drain, terraform destroy,
            force push, docker volume rm / prune, Redis del / unlink / flush); any other destructive command passes.
            Review cadence and dates are the team's numbers.
TEST:       tests/test_ops_check.py
CHANGED:    2026-12-08 · LilCheesy · operations role · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

KIND = re.compile(r"^#\s+(?P<kind>Runbook|Postmortem)\b", re.I | re.M)
RUNBOOK_SECTIONS = ("Overview", "Detection", "Triage", "Mitigation", "Verification", "Escalation", "Communication")
POSTMORTEM_SECTIONS = ("Summary", "Impact", "Timeline", "Root causes", "Action items", "Lessons")
OWNER = re.compile(r"^Owner:\s*\S", re.M)
VERIFIED = re.compile(r"^Last verified:\s*(?P<date>\S+)", re.M)
REVIEW = re.compile(r"^Review every:\s*(?P<days>\d+)\s*days?\b", re.M | re.I)
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
STEP = re.compile(r"^\s*\d+\.\s+")
ITEM = re.compile(r"^\s*(?:\d+\.|[-*])\s+\S")
DESTRUCTIVE = re.compile(
    r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)|TRUNCATE|DELETE\s+FROM|pg_terminate_backend"
    r"|rm\s+-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)|kubectl\s+delete|terraform\s+destroy|push\s+(?:-f|--force)"
    r"|docker\s+(?:volume\s+rm|system\s+prune)|kubectl\s+drain|FLUSH(?:ALL|DB)|redis-cli\b[^\n`]*\s(?:del|unlink))\b",
    re.I)  # a closed list: a family it does not know passes (see CAUTION)
TIMELINE = re.compile(r"^\s*[-*]\s+(?:(?P<date>\d{4}-\d{2}-\d{2})[ T])?(?P<h>\d{1,2}):(?P<m>\d{2})\b")
MIN_TIMELINE = 2  # one entry is a time, not a timeline
TABLE_SEPARATOR = re.compile(r"^\s*\|[\s:|-]+\|\s*$")
ACTION_COLUMNS = ("owner", "due", "ticket")
BLAME = re.compile(r"\bhuman error\b|\bfault of\b|\bto blame\b|\bcareless(?:ness)?\b|\bnegligen(?:t|ce)\b"
                   r"|\bshould have known\b|\b(?:caused|broken|broke)\s+by\s+@[\w-]+|@[\w-]+\s+(?:broke|caused)\b",
                   re.I)
H2 = "## "
QUOTE_CHARS = 80  # how much of a line a finding repeats
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2


def _f(rule: str, file: str, why: str) -> Dict[str, str]:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields.
    RUNS WHEN:    every rule.
    PARAMS:       rule: RB-* / PM-* id; file: path relative to the root; why: the reason.
    RETURNS:      finding dict.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    return {"rule": rule, "file": file, "why": why}


def _date(text: Optional[str]) -> Optional[dt.date]:
    """WHAT:       a YYYY-MM-DD date, or None.
    WHY:          verification and due dates must be real days.
    RUNS WHEN:    runbook meta, action items.
    PARAMS:       text: candidate.
    RETURNS:      date or None.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if not text or not ISO_DATE.match(text):
        return None
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        return None


def _sections(text: str) -> Dict[str, List[str]]:
    """WHAT:       "## " heading → its lines.
    WHY:          every rule looks inside a named section.
    RUNS WHEN:    _runbook(), _postmortem().
    PARAMS:       text: Markdown.
    RETURNS:      dict in file order.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    out: Dict[str, List[str]] = {}
    name = None
    for line in text.splitlines():
        if line.startswith(H2):
            name = line[len(H2):].strip()
            out[name] = []
        elif name is not None:
            out[name].append(line)
    return out


def _blocks(lines: List[str], start: "re.Pattern[str]") -> List[List[str]]:
    """WHAT:       the lines grouped into blocks, each starting at a line that matches `start`.
    WHY:          a step or an item owns the lines under it until the next one.
    RUNS WHEN:    steps, root causes.
    PARAMS:       lines: section lines; start: pattern of a block's first line.
    RETURNS:      blocks (lines before the first match are dropped).
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    out: List[List[str]] = []
    for line in lines:
        if start.match(line):
            out.append([line])
        elif out:
            out[-1].append(line)
    return out


def _starts(block: List[str], label: str) -> bool:
    """WHAT:       True when a line of the block starts with the label (after indentation).
    WHY:          Expect / If it fails / Dry run / Evidence are written as labelled lines.
    RUNS WHEN:    step and root-cause rules.
    PARAMS:       block: lines; label: e.g. "Expect:".
    RETURNS:      bool.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    return any(line.strip().startswith(label) for line in block)


def _meta_faults(text: str, today: dt.date) -> List[str]:
    """WHAT:       RB-META reasons: owner, last-verified date (real, not future), review cadence, overdue.
    WHY:          a runbook nobody owns or nobody has run lately is wrong in ways nobody knows.
    RUNS WHEN:    _runbook().
    PARAMS:       text: runbook; today: the day of the check.
    RETURNS:      reasons.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    out = [] if OWNER.search(text) else ["no 'Owner:' line"]
    m, review = VERIFIED.search(text), REVIEW.search(text)
    day = _date(m.group("date")) if m else None
    if day is None or day > today:
        out.append("'Last verified: YYYY-MM-DD' is missing, not a date, or in the future")
    if review is None:
        out.append("no 'Review every: N days' line")
    elif day is not None and day + dt.timedelta(days=int(review.group("days"))) < today:
        out.append(f"last verified {day} is older than its review cadence ({review.group('days')} days)")
    return out


def _step_faults(block: List[str]) -> List[Tuple[str, str]]:
    """WHAT:       RB-STEP and RB-DESTRUCTIVE reasons for one numbered step.
    WHY:          every command says what success looks like and what to do when it fails; destructive commands
                  are previewed first.
    RUNS WHEN:    _runbook(), per step.
    PARAMS:       block: the step's lines.
    RETURNS:      (rule, reason) pairs.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if not any("`" in line for line in block):
        return []
    title = block[0].strip()[:QUOTE_CHARS]
    out = []
    missing = [lab for lab in ("Expect:", "If it fails:") if not _starts(block, lab)]
    if missing:
        out.append(("RB-STEP", f"step {title!r} has no {' / '.join(missing)}"))
    acts = "\n".join(line for line in block if not line.strip().startswith("Dry run:"))
    if DESTRUCTIVE.search(acts) and not _starts(block, "Dry run:"):
        out.append(("RB-DESTRUCTIVE", f"step {title!r} runs a destructive command without a 'Dry run:' line"))
    return out


def _runbook(text: str, rel: str, today: dt.date) -> List[Dict[str, str]]:
    """WHAT:       every RB-* finding for one runbook.
    WHY:          spec STD-002 G10b: a runbook is read under stress; each rule removes one way it fails then.
    RUNS WHEN:    check(), per runbook.
    PARAMS:       text: runbook; rel: its path; today: the day of the check.
    RETURNS:      findings.
    TEST:         tests/test_ops_check.py::test_each_runbook_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    out = [_f("RB-META", rel, why) for why in _meta_faults(text, today)]
    secs = _sections(text)
    missing = [s for s in RUNBOOK_SECTIONS if s not in secs]
    if missing:
        out.append(_f("RB-SECTIONS", rel, f"missing sections: {', '.join(missing)}"))
    for lines in secs.values():
        for block in _blocks(lines, STEP):
            out += [_f(rule, rel, why) for rule, why in _step_faults(block)]
    return out


def _timeline_faults(lines: List[str]) -> List[str]:
    """WHAT:       PM-TIMELINE reasons: fewer than MIN_TIMELINE time-stamped entries, or entries out of order.
    WHY:          the order of events is the backbone of the analysis.
    RUNS WHEN:    _postmortem().
    PARAMS:       lines: Timeline section.
    RETURNS:      reasons.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    keys = [(m.group("date") or "", int(m.group("h")), int(m.group("m"))) for m in map(TIMELINE.match, lines) if m]
    if len(keys) < MIN_TIMELINE:
        return [f"{len(keys)} time-stamped entr{'y' if len(keys) == 1 else 'ies'} ('- [YYYY-MM-DD] HH:MM what "
                f"happened'); a timeline needs {MIN_TIMELINE}+"]
    return [] if keys == sorted(keys) else ["timeline entries are not in time order"]


def _table_rows(lines: List[str]) -> List[List[str]]:
    """WHAT:       the cells of every Markdown table row in lines, separator rows left out.
    WHY:          keeps _action_faults small (rule C7).
    RUNS WHEN:    _action_faults().
    PARAMS:       lines: section lines.
    RETURNS:      rows of stripped cells; the first is the header when a table is present.
    CHANGED:      2026-12-09 · LilCheesy · operations role · new"""
    return [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in lines
            if ln.strip().startswith("|") and not TABLE_SEPARATOR.match(ln)]


def _action_faults(lines: List[str]) -> List[str]:
    """WHAT:       PM-ACTIONS reasons: no table with Owner / Due / Ticket, no row, or a row with an empty owner or
                  ticket or a due that is not a date.
    WHY:          an action with no owner, date or ticket does not happen.
    RUNS WHEN:    _postmortem().
    PARAMS:       lines: Action items section.
    RETURNS:      reasons.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    rows = _table_rows(lines)
    head = [c.lower() for c in rows[0]] if rows else []
    if not all(col in head for col in ACTION_COLUMNS):
        return [f"no action table with columns {', '.join(c.title() for c in ACTION_COLUMNS)}"]
    cols = [head.index(c) for c in ACTION_COLUMNS]
    bad = [f"action {row[0][:QUOTE_CHARS]!r} needs an owner, a ticket and a due date (YYYY-MM-DD)"
           for row in rows[1:] if not _row_ok(row + [""] * len(head), *cols)]  # a short row reads as empty cells
    return bad if rows[1:] else ["the action table has no row"]


def _row_ok(row: List[str], owner: int, due: int, ticket: int) -> bool:
    """WHAT:       True when an action row has an owner, a ticket and a due date that is a real YYYY-MM-DD.
    WHY:          split out of _action_faults to keep it small (rule C7).
    RUNS WHEN:    _action_faults(), per row.
    PARAMS:       row: cells, padded; owner: index of the Owner column; due: index of Due; ticket: index of Ticket.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · operations role · new"""
    return bool(row[owner]) and bool(row[ticket]) and _date(row[due]) is not None


def _postmortem(text: str, rel: str) -> List[Dict[str, str]]:
    """WHAT:       every PM-* finding for one postmortem.
    WHY:          spec STD-002 G10b / Q52: a postmortem teaches only when it is ordered, evidenced, owned and
                  blameless.
    RUNS WHEN:    check(), per postmortem.
    PARAMS:       text: postmortem; rel: its path.
    RETURNS:      findings.
    TEST:         tests/test_ops_check.py::test_each_postmortem_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    secs = _sections(text)
    missing = [s for s in POSTMORTEM_SECTIONS if s not in secs]
    out = [_f("PM-SECTIONS", rel, f"missing sections: {', '.join(missing)}")] if missing else []
    out += [_f("PM-TIMELINE", rel, why) for why in _timeline_faults(secs.get("Timeline", []))]
    for block in _blocks(secs.get("Root causes", []), ITEM):
        if not _starts(block, "Evidence:"):
            out.append(_f("PM-EVIDENCE", rel, f"root cause {block[0].strip()[:QUOTE_CHARS]!r} has no 'Evidence:'"))
    out += [_f("PM-ACTIONS", rel, why) for why in _action_faults(secs.get("Action items", []))]
    out += [_f("PM-BLAME", rel, f"blame wording {m.group(0)!r}: describe the condition that allowed it")
            for m in BLAME.finditer(text)]
    return out


def _documents(root: Path, files: Optional[List[Path]]) -> List[Path]:
    """WHAT:       the files to read: the given ones, else docs/runbooks/*.md and docs/postmortems/*.md.
    WHY:          a project keeps them in known folders; a reviewer may point at one file.
    RUNS WHEN:    check().
    PARAMS:       root: project root; files: explicit files or None.
    RETURNS:      sorted paths.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if files:
        return list(files)
    return sorted([*(root / "docs" / "runbooks").glob("*.md"), *(root / "docs" / "postmortems").glob("*.md")])


def check(root: Path, files: Optional[List[Path]] = None, today: Optional[dt.date] = None) -> Dict[str, Any]:
    """WHAT:       RB-* and PM-* rules over the runbooks and postmortems of a project.
    WHY:          one call for the CLI, the skills and the tests.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: project root; files: explicit files or None; today: the day of the check (tests fix it).
    RETURNS:      {"verdict": PASS | BLOCK | NOT_RUN, "findings", "runbooks", "postmortems"}; files whose H1 is
                  neither kind are not counted; NOT_RUN when none is.
    TEST:         tests/test_ops_check.py::test_complete_runbook_and_postmortem_pass
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    today = today or dt.date.today()
    findings: List[Dict[str, str]] = []
    seen = {"runbook": 0, "postmortem": 0}
    for p in _documents(root, files):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = KIND.search(text)
        if not m:
            continue
        kind = m.group("kind").lower()
        rel = p.resolve().relative_to(root.resolve()).as_posix() if p.resolve().is_relative_to(root.resolve()) else str(p)
        seen[kind] += 1
        findings += _runbook(text, rel, today) if kind == "runbook" else _postmortem(text, rel)
    verdict = "NOT_RUN" if not any(seen.values()) else "BLOCK" if findings else "PASS"
    return {"verdict": verdict, "findings": findings, "runbooks": seen["runbook"],
            "postmortems": seen["postmortem"]}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check runbooks and postmortems and print the verdict (text, or JSON with --json).
    WHY:          run before a runbook is published and before a postmortem is closed.
    RUNS WHEN:    `python tk_ops_check.py [--root .] [--json] [files...]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 nothing checked.
    AFFECTS:      stdout / stderr only.
    TEST:         tests/test_ops_check.py::test_nothing_to_check_exits_2
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen runbook and postmortem gate")
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    r = check(a.root, a.files or None)
    if r["verdict"] == "NOT_RUN":
        print(f"nothing checked: no '# Runbook' or '# Postmortem' document under {a.root}", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}: {f['why']}")
        print(f"{r['verdict']} | runbooks {r['runbooks']} | postmortems {r['postmortems']}")
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
