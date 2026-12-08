#!/usr/bin/env python3
"""Architecture decision record gate: decisions are complete, linked, indexed, match today's code, and never rewritten.

WHAT:       Reads every NNNN-slug.md in the ADR folder (default docs/adr) and its README.md index, and reports every
            ADR-* rule broken: file name and title number, required lines and sections, at least two options, a known
            status, both-way supersede links, an index that matches the files, code paths that exist (for Proposed and
            Accepted decisions), and, against a git base, an Accepted ADR edited outside its Status line or deleted.
WHY:        Code standard spec STD-002 G9 (approved 08/12/2026, owner decisions Q42-Q45). Public ADR guides say
            "do not change accepted ADRs; supersede them" in prose only; this makes it a rule.
RUNS WHEN:  tk-design, after writing an ADR, and in CI:
            `python .trust-kitchen/scripts/tk_adr_check.py [--root .] [--dir docs/adr] [--base origin/main] [--json]`.
AFFECTS:    Reads files and runs read-only git commands. Exit 0 PASS · 1 BLOCK · 2 folder missing (nothing checked).
CAUTION:    Judges the record, not the decision: whether the chosen option is right is the owner's call. A path is
            any backticked token with a slash and a file extension (or a trailing slash).
SECURITY:   git is called with an argument list, no shell; the base ref comes from the person or CI running it.
TEST:       tests/test_adr_check.py
CHANGED:    2026-12-08 · LilCheesy · requirements and design roles · new
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ADR_NAME = re.compile(r"^(\d{4})-[a-z0-9][a-z0-9-]*\.md$")
NOT_ADR = {"README.md", "template.md"}  # the index and the team's template live next to the records
SECTIONS = ("Context", "Options", "Decision", "Consequences")
STATUSES = ("Proposed", "Accepted", "Rejected", "Deprecated")  # plus "Superseded by NNNN"
LIVE = ("Proposed", "Accepted")  # only these must match today's code
MIN_OPTIONS = 2  # one option is a description, not a decision
TITLE = re.compile(r"^#\s+(\d{4})\b", re.M)
STATUS = re.compile(r"^Status:\s*(.+?)\s*$", re.M)
DATE = re.compile(r"^Date:\s*\d{4}-\d{2}-\d{2}\s*$", re.M)
SUPERSEDED_BY = re.compile(r"^Superseded by (\d{4})$")
SUPERSEDES = re.compile(r"^Supersedes:\s*(\d{4})\s*$", re.M)
CODE = re.compile(r"`([^`\s]+)`")
PATHLIKE = re.compile(r"^[\w.\-/]+$")
EXTENSIONS = {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".ts", ".tsx", ".js", ".jsx", ".sql", ".sh", ".go",
              ".rs", ".java", ".cs", ".html", ".css", ".txt", ".cfg", ".ini"}
INDEX_ROW = re.compile(r"\[(\d{4})\]\(([^)]+)\)")
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2


def _f(rule: str, file: str, why: str) -> Dict[str, str]:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields.
    RUNS WHEN:    every rule.
    PARAMS:       rule: ADR-* id; file: path relative to the root; why: the reason.
    RETURNS:      finding dict.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return {"rule": rule, "file": file, "why": why}


def parse(text: str) -> Dict[str, Any]:
    """WHAT:       the parts of one ADR the rules judge.
    WHY:          one reading of the record for every rule.
    RUNS WHEN:    check().
    PARAMS:       text: ADR markdown.
    RETURNS:      {"number", "status", "dated", "sections", "options", "supersedes", "paths"}.
    TEST:         tests/test_adr_check.py::test_parse_reads_the_parts_the_rules_judge
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    lines = text.splitlines()
    title, status, sup = TITLE.search(text), STATUS.search(text), SUPERSEDES.search(text)
    return {"number": title.group(1) if title else None, "status": status.group(1) if status else None,
            "dated": bool(DATE.search(text)), "sections": [ln[3:].strip() for ln in lines if ln.startswith("## ")],
            "options": _options(lines), "supersedes": sup.group(1) if sup else None,
            "paths": [t for t in CODE.findall(text) if _is_path(t)]}


def _options(lines: List[str]) -> int:
    """WHAT:       how many "### " headings sit under "## Options" (up to the next "## ").
    WHY:          ADR-OPTIONS counts options, not every sub-heading of the record.
    RUNS WHEN:    parse().
    PARAMS:       lines: ADR lines.
    RETURNS:      count, 0 when there is no Options section.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    start = next((i for i, ln in enumerate(lines) if ln.startswith("## Options")), None)
    if start is None:
        return 0
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return sum(ln.startswith("### ") for ln in lines[start:end])


def _is_path(token: str) -> bool:
    """WHAT:       True when a backticked token names a file or folder of the project.
    WHY:          ADR-PATHS checks only tokens that clearly are paths, not commands or identifiers.
    RUNS WHEN:    parse().
    PARAMS:       token: text inside backticks.
    RETURNS:      bool.
    CAUTION:      a token without "/" (`app.py`) is not checked: too many identifiers look like file names.
    SECURITY:     pure string test; Path() here only reads the suffix and never touches the file system.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    token = re.sub(r":\d+$", "", token)
    if "://" in token or "/" not in token or not PATHLIKE.match(token):
        return False
    return token.endswith("/") or Path(token).suffix in EXTENSIONS


def _base_status(status: Optional[str]) -> str:
    """WHAT:       the status word ("Superseded" for "Superseded by NNNN").
    WHY:          the index writes the word; the record also names the successor.
    RUNS WHEN:    check_record(), check_index().
    PARAMS:       status: Status line value.
    RETURNS:      first word, or "".
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return (status or "").split(" ")[0]


def check_record(name: str, rel: str, a: Dict[str, Any], root: Path) -> List[Dict[str, str]]:
    """WHAT:       ADR-NAME, ADR-SECTIONS, ADR-OPTIONS, ADR-STATUS and ADR-PATHS on one record.
    WHY:          a record without context, options or consequences cannot be judged later.
    RUNS WHEN:    check(), per ADR file.
    PARAMS:       name: file name; rel: path relative to the root; a: parse(); root: project root.
    RETURNS:      findings.
    TEST:         tests/test_adr_check.py::test_each_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out = _frame(name, rel, a)
    if _base_status(a["status"]) in LIVE:
        gone = [p for p in a["paths"] if not (root / re.sub(r":\d+$", "", p)).exists()]
        if gone:
            out.append(_f("ADR-PATHS", rel, f"names code that does not exist: {', '.join(gone)}"))
    return out


def _frame(name: str, rel: str, a: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       ADR-NAME, ADR-SECTIONS, ADR-OPTIONS and ADR-STATUS on one record.
    WHY:          the shape of the record, judged apart from the code it names.
    RUNS WHEN:    check_record().
    PARAMS:       name: file name; rel: path relative to the root; a: parse().
    RETURNS:      findings.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out: List[Dict[str, str]] = []
    m = ADR_NAME.match(name)
    if not m or a["number"] != m.group(1):
        out.append(_f("ADR-NAME", rel, "file must be NNNN-slug.md and its title must start with the same number"))
    missing = _missing(a)
    if missing:
        out.append(_f("ADR-SECTIONS", rel, f"missing: {', '.join(missing)}"))
    if a["options"] < MIN_OPTIONS:
        out.append(_f("ADR-OPTIONS", rel, f"{a['options']} option(s) under Options: a decision needs {MIN_OPTIONS}+"))
    if a["status"] and a["status"] not in STATUSES and not SUPERSEDED_BY.match(a["status"]):
        out.append(_f("ADR-STATUS", rel, f"status {a['status']!r} not in {STATUSES} or 'Superseded by NNNN'"))
    return out


def _missing(a: Dict[str, Any]) -> List[str]:
    """WHAT:       the required parts the record lacks: sections, then Date, then Status.
    WHY:          ADR-SECTIONS names everything missing in one finding.
    RUNS WHEN:    _frame().
    PARAMS:       a: parse().
    RETURNS:      names, empty when complete.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return ([s for s in SECTIONS if s not in a["sections"]] + ([] if a["dated"] else ["Date"])
            + ([] if a["status"] else ["Status"]))


def check_supersede(adrs: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """WHAT:       ADR-SUPERSEDE: "Superseded by X" needs X to exist and say "Supersedes" back, and the reverse.
    WHY:          a reader landing on an old decision must reach the one that replaced it, and back.
    RUNS WHEN:    check().
    PARAMS:       adrs: number -> {"rel", **parse()}.
    RETURNS:      findings.
    TEST:         tests/test_adr_check.py::test_each_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out: List[Dict[str, str]] = []
    for num, a in adrs.items():
        m = SUPERSEDED_BY.match(a["status"] or "")
        if m and adrs.get(m.group(1), {}).get("supersedes") != num:
            out.append(_f("ADR-SUPERSEDE", a["rel"], f"superseded by {m.group(1)}, which is missing or does not "
                                                     f"say 'Supersedes: {num}'"))
        old = a["supersedes"]
        if old and adrs.get(old, {}).get("status") != f"Superseded by {num}":
            out.append(_f("ADR-SUPERSEDE", a["rel"], f"supersedes {old}, which is missing or not "
                                                     f"'Superseded by {num}'"))
    return out


def check_index(d: Path, rel_dir: str, adrs: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """WHAT:       ADR-INDEX: README.md lists every record once with its status word, and only files that exist.
    WHY:          the index is how people find decisions; a stale index hides them.
    RUNS WHEN:    check().
    PARAMS:       d: ADR folder; rel_dir: its path relative to the root; adrs: number -> record.
    RETURNS:      findings.
    TEST:         tests/test_adr_check.py::test_each_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    idx = d / "README.md"
    rel = f"{rel_dir}/README.md"
    if not idx.is_file():
        return [_f("ADR-INDEX", rel, "no index (README.md) in the ADR folder")]
    out: List[Dict[str, str]] = []
    listed: Dict[str, str] = {}
    for line in idx.read_text(encoding="utf-8").splitlines():
        m = INDEX_ROW.search(line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        num, target = m.groups()
        listed[num] = _base_status(cells[-1])
        if not (d / target).is_file():
            out.append(_f("ADR-INDEX", rel, f"lists {target}, which does not exist"))
    for num, a in adrs.items():
        if num not in listed:
            out.append(_f("ADR-INDEX", rel, f"{a['rel']} is not in the index"))
        elif listed[num] != _base_status(a["status"]):
            out.append(_f("ADR-INDEX", rel, f"{num} is '{listed[num]}' in the index but '{a['status']}' in the record"))
    return out


def _git(root: Path, *args: str) -> Optional[str]:
    """WHAT:       stdout of a read-only git command, or None when it fails.
    WHY:          the immutability rule reads the base version of each record.
    RUNS WHEN:    check_immutable().
    PARAMS:       root: repository; args: git arguments.
    RETURNS:      text or None.
    AFFECTS:      starts a git process in root (read-only: ls-tree, show); writes nothing.
    SECURITY:     argument list, no shell; read-only commands only (ls-tree, show).
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else None


def _body(text: str) -> List[str]:
    """WHAT:       the record without its Status line and trailing spaces.
    WHY:          changing the status of an accepted decision is allowed; changing anything else is not.
    RUNS WHEN:    check_immutable().
    PARAMS:       text: ADR markdown.
    RETURNS:      lines to compare.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return [ln.rstrip() for ln in text.splitlines() if not ln.startswith("Status:")]


def check_immutable(root: Path, rel_dir: str, base: str) -> List[Dict[str, str]]:
    """WHAT:       ADR-IMMUTABLE: every record Accepted at `base` still exists and differs only in its Status line.
    WHY:          an accepted decision is replaced by a new record (Supersedes), never rewritten in place.
    RUNS WHEN:    check() with a base.
    PARAMS:       root: repository; rel_dir: ADR folder relative to the root; base: git ref.
    RETURNS:      findings; one finding when the base cannot be read (not checked is not clean).
    TEST:         tests/test_adr_check.py::test_accepted_adr_is_immutable_but_its_status_may_change
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    listing = _git(root, "ls-tree", "--name-only", base, "--", f"{rel_dir}/")
    if listing is None:
        return [_f("ADR-IMMUTABLE", rel_dir, f"cannot read base {base!r}: immutability not checked")]
    out: List[Dict[str, str]] = []
    for rel in listing.split():
        old = _git(root, "show", f"{base}:{rel}") if ADR_NAME.match(Path(rel).name) else None
        if old is None or parse(old)["status"] != "Accepted":
            continue
        now = root / rel
        if not now.is_file():
            out.append(_f("ADR-IMMUTABLE", rel, f"Accepted at {base} and deleted: supersede it instead"))
        elif _body(now.read_text(encoding="utf-8")) != _body(old):
            out.append(_f("ADR-IMMUTABLE", rel, f"Accepted at {base} and edited beyond its Status line: write a new "
                                                f"ADR that supersedes it"))
    return out


def check(root: Path, adr_dir: Path, base: Optional[str] = None) -> Dict[str, Any]:
    """WHAT:       every ADR-* rule on one ADR folder, and the verdict.
    WHY:          spec STD-002 G9-02: the script, not the designer, says whether the records hold.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: project root; adr_dir: ADR folder relative to the root; base: git ref for ADR-IMMUTABLE.
    RETURNS:      {"verdict", "findings", "adrs"}.
    AFFECTS:      reads files; read-only git when base is given.
    TEST:         tests/test_adr_check.py::test_complete_folder_passes
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    d, rel_dir = root / adr_dir, adr_dir.as_posix().rstrip("/")
    findings: List[Dict[str, str]] = []
    adrs: Dict[str, Dict[str, Any]] = {}
    for p in sorted(x for x in d.glob("*.md") if x.name not in NOT_ADR):
        rel = f"{rel_dir}/{p.name}"
        a = {**parse(p.read_text(encoding="utf-8")), "rel": rel}
        findings += check_record(p.name, rel, a, root)
        adrs[a["number"] or p.name] = a
    findings += check_supersede(adrs) + check_index(d, rel_dir, adrs)
    if base:
        findings += check_immutable(root, rel_dir, base)
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "adrs": sorted(adrs)}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check one ADR folder and print the verdict (text, or JSON with --json).
    WHY:          tk-design's last step; CI runs it with --base so accepted decisions stay as accepted.
    RUNS WHEN:    `python tk_adr_check.py [--root .] [--dir docs/adr] [--base REF] [--json]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 the ADR folder does not exist (nothing checked).
    AFFECTS:      stdout / stderr only.
    TEST:         tests/test_adr_check.py::test_missing_folder_exits_2
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen architecture decision record gate")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--dir", type=Path, default=Path("docs/adr"))
    ap.add_argument("--base")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not (a.root / a.dir).is_dir():
        print(f"nothing checked: {a.root / a.dir} does not exist", file=sys.stderr)
        return EXIT_NOT_RUN
    r = check(a.root, a.dir, a.base)
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}: {f['why']}")
        print(f"{r['verdict']} | records {len(r['adrs'])} | immutability "
              f"{'checked against ' + a.base if a.base else 'not checked (no --base)'}")
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
