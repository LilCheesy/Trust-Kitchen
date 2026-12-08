#!/usr/bin/env python3
"""Notices gate: every third-party source is credited, and every credit is complete.

WHAT:       Reads the table of THIRD_PARTY_NOTICES.md and reports NOT-ROW (a row without a link, holder, SPDX id,
            commit or dated read, or without exactly one kind of use: "Idea only" or "**copied**"), NOT-CREDIT (no
            section names the project and its holder), NOT-TEXT (copied material without the holder's copyright line
            and the licence's own text in that project's section), NOT-SHARE (copied under a licence that does not
            allow it here) and NOT-UNLISTED (a file of the repository names another holder, another SPDX licence or a
            "copied from <url>" source that the page does not list).
WHY:        Code standard spec STD-002 G11b (approved 09/12/2026). Permissive licences ask for one thing in return:
            the notice travels with the copy. A credit page written by hand drifts; this checks it both ways.
RUNS WHEN:  tk-notices, when a change copies or adapts outside material, and before a release:
            `python .trust-kitchen/scripts/tk_notices_check.py [--root .] [--notices THIRD_PARTY_NOTICES.md] [--json]`.
AFFECTS:    Reads the page, LICENSE and the repository's files (git ls-files, or a folder walk outside git). Prints the
            report; exit 0 PASS · 1 BLOCK · 2 no page, or a page without the four columns.
CAUTION:    Offline: it cannot tell whether a commit still exists upstream or whether the licence column is right;
            it checks that the page is complete and consistent with the code. Only material the code marks (a
            copyright line with a year, an SPDX id, "copied / adapted / ported / vendored / taken from <url>") is
            found in reverse; unmarked copying is not. Not legal advice.
TEST:       tests/test_notices_check.py
CHANGED:    2026-12-09 · LilCheesy · notices check · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

DEFAULT_PAGE = "THIRD_PARTY_NOTICES.md"
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2
COLUMNS = {"project": ("project",), "licence": ("licence", "license"), "version": ("version read",),
           "use": ("what was used",)}
OWN_FILES = re.compile(r"^(?:LICEN[CS]E|COPYING)(?:\.\w+)?$", re.I)  # the project's own licence, at the root only
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 2 * 1024 * 1024  # larger files are counted as not read
URL_KEY_PARTS = 2            # host/owner/repo identifies a source on code hosts

LINK = re.compile(r"\[(?P<name>[^\]]+)\]\((?P<url>[^)\s]+)\)")
HOLDER = re.compile(r"\((?P<holder>[^()]+)\)\s*$")
HTTP = re.compile(r"^https?://[^/\s]+")
COMMIT = re.compile(r"^commit `[0-9a-f]{7,40}`$")
READ_ON = re.compile(r"\bread (?P<date>\d{4}-\d{2}-\d{2})$")
COPIED = "**copied**"
IDEA = "idea only"
URL = re.compile(r"https?://[^\s<>()\[\]`'\"]+")
COPYRIGHT = re.compile(r"(?:\bCopyright\b\s*(?:\([cC]\)|©)?|©)\s*\d{4}(?:\s*[-–,]\s*\d{4})*\s*,?\s+"
                       r"(?P<holder>[^\\\"'<>`|\n]+)")
HOLDER_END = re.compile(r"\s{2}|\.\s|\.$|\bAll rights reserved\b", re.I)
SPDX = re.compile(r"SPDX-License-Identifier:\s*(?P<id>[A-Za-z0-9.+-]+)")
PROVENANCE = re.compile(r"\b(?:copied|adapted|ported|vendored|taken)\s+from\s+(?P<url>https?://[^\s<>()\[\]`'\"]+)",
                        re.I)
LICENCE_SUFFIX = re.compile(r"(?:-only|-or-later|\+)$")

# Licences that allow copying into this MIT repository, each with phrases of its own text that must travel with
# the copy. Anything else (copyleft, share-alike, non-commercial, unknown) needs an owner decision: NOT-SHARE.
TEXT_MARKERS: Dict[str, Tuple[str, ...]] = {
    "MIT": ("Permission is hereby granted", "shall be included"),
    "BSD-2-Clause": ("Redistribution and use in source and binary forms",),
    "BSD-3-Clause": ("Redistribution and use in source and binary forms",),
    "0BSD": ("Permission to use, copy, modify, and/or distribute",),
    "ISC": ("Permission to use, copy, modify, and/or distribute",),
    "Apache-2.0": ("Licensed under the Apache License, Version 2.0",),
    "Zlib": ("This software is provided 'as-is'",),
    "Unlicense": ("This is free and unencumbered software",),
    "PSF-2.0": ("PYTHON SOFTWARE FOUNDATION LICENSE",),
    "BSL-1.0": ("Boost Software License",),
    "CC0-1.0": ("creativecommons.org/publicdomain/zero/1.0",),
    "CC-BY-3.0": ("creativecommons.org/licenses/by/3.0",),
    "CC-BY-4.0": ("creativecommons.org/licenses/by/4.0",),
}
NOT_COPYABLE = {"CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-ND-4.0", "MPL-2.0",
                "LGPL-2.1", "LGPL-3.0", "GPL-2.0", "GPL-3.0", "AGPL-3.0", "EPL-2.0", "SSPL-1.0", "EUPL-1.2"}
KNOWN_IDS = set(TEXT_MARKERS) | NOT_COPYABLE
LICENCE_TITLES = {"MIT License": "MIT", "Apache License": "Apache-2.0", "BSD 3-Clause": "BSD-3-Clause",
                  "BSD 2-Clause": "BSD-2-Clause", "ISC License": "ISC"}

Finding = Dict[str, Any]


def _f(rule: str, file: str, line: Optional[int], why: str) -> Finding:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields so the reader knows where and what to fix.
    RUNS WHEN:    every rule.
    PARAMS:       rule: rule id; file: path relative to the root; line: 1-based line or None; why: reason.
    RETURNS:      {"rule", "file", "line", "why"}.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    return {"rule": rule, "file": file, "line": line, "why": why}


# --- the page ------------------------------------------------------------------------------------------------------

def _cells(line: str) -> List[str]:
    """WHAT:       the cells of one Markdown table line.
    WHY:          the table is the page's index of sources.
    RUNS WHEN:    _table().
    PARAMS:       line: a line starting with "|".
    RETURNS:      stripped cell texts.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _columns(header: List[str]) -> Optional[Dict[str, int]]:
    """WHAT:       the index of each required column, or None when one is missing.
    WHY:          the columns may be in any order; all four must be there.
    RUNS WHEN:    _table().
    PARAMS:       header: header cells.
    RETURNS:      {"project", "licence", "version", "use"} → index, or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    low = [h.lower() for h in header]
    found: Dict[str, int] = {}
    for key, names in COLUMNS.items():
        index = next((i for i, h in enumerate(low) if h in names), None)
        if index is None:
            return None
        found[key] = index
    return found


def _table(lines: List[str]) -> Tuple[Dict[str, int], List[Tuple[int, List[str]]], int]:
    """WHAT:       the first Markdown table of the page: its columns, its rows (line number, cells), and the index
                  of the first line after it.
    WHY:          spec STD-002 G11b NOT-TABLE: the table is the list of sources every other rule reads.
    RUNS WHEN:    check().
    PARAMS:       lines: the page's lines.
    RETURNS:      (columns, rows, end).
    RAISES:       ValueError when there is no table or it lacks a required column.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    start = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("|")), None)
    cols = _columns(_cells(lines[start])) if start is not None else None
    if cols is None:
        raise ValueError("the first table must have the columns Project, Licence, Version read, What was used")
    end, rows = start + 1, []
    while end < len(lines) and lines[end].lstrip().startswith("|"):
        cells = _cells(lines[end])
        if not all(set(c) <= set("-: ") for c in cells):
            rows.append((end + 1, cells))
        end += 1
    return cols, rows, end


def _sections(lines: List[str]) -> List[str]:
    """WHAT:       the "## " sections after the table, each as one text (heading and body).
    WHY:          credits and licence texts live in sections; a section belongs to every project it names.
    RUNS WHEN:    check().
    PARAMS:       lines: the page's lines after the table.
    RETURNS:      section texts.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    out: List[List[str]] = []
    for ln in lines:
        if ln.startswith("## "):
            out.append([])
        if out:
            out[-1].append(ln)
    return ["\n".join(s) for s in out]


# --- NOT-ROW -------------------------------------------------------------------------------------------------------

def _project(cell: str) -> Optional[Dict[str, str]]:
    """WHAT:       name, URL and holder of the Project cell: `[name](https://…) … (holder)`.
    WHY:          a credit names where the material came from and who holds it.
    RUNS WHEN:    _row().
    PARAMS:       cell: Project cell.
    RETURNS:      {"name", "url", "holder"} or None when a part is missing.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    link = LINK.search(cell)
    holder = HOLDER.search(cell, link.end()) if link else None  # after the link: "(https://…)" is not a holder
    if not link or not holder or not HTTP.match(link.group("url")):
        return None
    return {"name": link.group("name").strip(), "url": link.group("url"), "holder": holder.group("holder").strip()}


def _read_ok(cell: str, today: dt.date) -> bool:
    """WHAT:       whether the Version read cell is `commit <7-40 hex>` or ends with `read YYYY-MM-DD` (a real date,
                  not in the future).
    WHY:          a credit must say which version was read, so the claim can be checked later.
    RUNS WHEN:    _row().
    PARAMS:       cell: Version read cell; today: the day of the check.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    if COMMIT.match(cell):
        return True
    m = READ_ON.search(cell)
    try:
        return bool(m) and dt.date.fromisoformat(m.group("date")) <= today
    except ValueError:
        return False


def _kind(cell: str) -> Optional[str]:
    """WHAT:       "idea" when the use starts with "Idea only", "copied" when it contains **copied**, None when it is
                  neither or both.
    WHY:          copying carries duties (notice, licence text) that an idea does not; the page must say which.
    RUNS WHEN:    _row().
    PARAMS:       cell: What was used cell.
    RETURNS:      "idea" | "copied" | None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    idea, copied = cell.lower().startswith(IDEA), COPIED in cell
    if idea == copied:
        return None
    return "idea" if idea else "copied"


def _row(cells: List[str], cols: Dict[str, int], today: dt.date) -> Tuple[Optional[Dict[str, str]], List[str]]:
    """WHAT:       one table row parsed, with the list of what is wrong in it.
    WHY:          spec STD-002 G11b NOT-ROW: the other rules need a complete row.
    RUNS WHEN:    check(), per row.
    PARAMS:       cells: row cells; cols: column indexes; today: the day of the check.
    RETURNS:      (row dict or None, problems).
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    get = {k: (cells[i] if i < len(cells) else "") for k, i in cols.items()}
    proj, kind, licence = _project(get["project"]), _kind(get["use"]), get["licence"]
    problems = [msg for bad, msg in (
        (proj is None, "Project needs [name](https://…) and the holder in parentheses"),
        (LICENCE_SUFFIX.sub("", licence) not in KNOWN_IDS, f"Licence `{licence}` is not one known SPDX id"),
        (not _read_ok(get["version"], today), "Version read needs `commit <hash>` or `read YYYY-MM-DD` (not future)"),
        (kind is None, 'What was used must say exactly one: starts with "Idea only", or contains **copied**'),
    ) if bad]
    if problems or proj is None or kind is None:  # the last two only narrow the types: problems covers them
        return None, problems
    return {**proj, "licence": LICENCE_SUFFIX.sub("", licence), "kind": kind}, []


# --- NOT-CREDIT / NOT-TEXT / NOT-SHARE -----------------------------------------------------------------------------

def _holder(m: "re.Match[str]") -> str:
    """WHAT:       the holder of a copyright match, cut at the end of the name.
    WHY:          a line ending "<holder>. All rights reserved." names only the holder, not the sentence after it.
    RUNS WHEN:    _text_ok(), _line_finding().
    PARAMS:       m: COPYRIGHT match.
    RETURNS:      holder text.
    CAUTION:      Markdown around the line ("(*Copyright … Name*)") is cut off: trailing * and _, and a ")" with no
                  "(" in the name; a real run on a documentation repository showed "Name*)".
    CHANGED:      2026-12-09 · LilCheesy · notices check · new; Markdown emphasis and closing parenthesis cut"""
    name = HOLDER_END.split(m.group("holder"), 1)[0].strip(" ,;:.*_")
    while name.endswith(")") and name.count(")") > name.count("("):
        name = name[:-1].rstrip(" ,;:.*_")
    return name


def _text_ok(row: Dict[str, str], section: str) -> bool:
    """WHAT:       whether a section carries the holder's copyright line and every marker phrase of the licence text.
    WHY:          spec STD-002 G11b NOT-TEXT: the notice and the licence must travel with a copy.
    RUNS WHEN:    _row_findings(), copied rows.
    PARAMS:       row: parsed row; section: one section that names the project.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    owners = [_holder(m) for m in COPYRIGHT.finditer(section)]
    return any(row["holder"] in h for h in owners) and all(p in section for p in TEXT_MARKERS[row["licence"]])


def _row_findings(row: Dict[str, str], sections: List[str], page: str, line: int) -> List[Finding]:
    """WHAT:       NOT-SHARE, NOT-TEXT or NOT-CREDIT for one complete row (at most one).
    WHY:          spec STD-002 G11b: a copy needs a licence that allows it and its text; an idea needs a credit.
    RUNS WHEN:    check(), per complete row.
    PARAMS:       row: parsed row; sections: page sections; page: page path for the finding; line: row line.
    RETURNS:      findings.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    own = [s for s in sections if row["name"] in s]
    if row["kind"] == "copied" and row["licence"] not in TEXT_MARKERS:
        return [_f("NOT-SHARE", page, line, f"{row['name']} is copied under {row['licence']}, which this repository "
                                            "cannot take without an owner decision; use the idea only or ask")]
    if row["kind"] == "copied" and not any(_text_ok(row, s) for s in own):
        return [_f("NOT-TEXT", page, line, f"{row['name']} is copied: a section naming it needs the line "
                                           f"'Copyright … {row['holder']}' and the {row['licence']} licence text")]
    if row["kind"] == "idea" and not any(row["holder"] in s for s in own):
        return [_f("NOT-CREDIT", page, line, f"no section names {row['name']} and its holder {row['holder']}")]
    return []


# --- NOT-UNLISTED --------------------------------------------------------------------------------------------------

def _url_key(url: str) -> str:
    """WHAT:       host plus the first two path parts of a URL ("github.com/owner/repo").
    WHY:          a file adapted from one file of a repository is covered by the repository's credit.
    RUNS WHEN:    _context(), _line_finding().
    PARAMS:       url: http(s) URL.
    RETURNS:      lower-case key.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    parts = urlsplit(url)
    path = [p for p in parts.path.split("/") if p][:URL_KEY_PARTS]
    return "/".join([parts.netloc.lower(), *path]).lower()


def _owner(root: Path) -> Tuple[str, str]:
    """WHAT:       the repository owner's copyright holder and licence id, from the root LICENSE file.
    WHY:          the owner's own copyright lines and licence id need no credit.
    RUNS WHEN:    _context().
    PARAMS:       root: repository root.
    RETURNS:      (holder or "", SPDX id or "").
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    lic = next((p for p in sorted(root.glob("*")) if p.is_file() and OWN_FILES.match(p.name)), None)
    text = lic.read_text(encoding="utf-8", errors="replace") if lic else ""
    m = COPYRIGHT.search(text)
    first = text.strip().splitlines()[0] if text.strip() else ""
    licence = next((spdx for title, spdx in LICENCE_TITLES.items() if first.startswith(title)), "")
    return (_holder(m) if m else ""), licence


def _context(root: Path, page_text: str) -> Dict[str, Any]:
    """WHAT:       what the reverse check compares with: page text, source keys of every URL on the page, owner.
    WHY:          one place builds it, so each line is checked against the same facts.
    RUNS WHEN:    check().
    PARAMS:       root: repository root; page_text: the notices page.
    RETURNS:      {"page", "sources", "owner", "licence"}.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    owner, licence = _owner(root)
    return {"page": page_text, "sources": {_url_key(u) for u in URL.findall(page_text)}, "owner": owner,
            "licence": licence}


def _line_finding(rel: str, no: int, text: str, ctx: Dict[str, Any]) -> Optional[Finding]:
    """WHAT:       NOT-UNLISTED for one line that names another holder, another licence or a source URL the page
                  does not list.
    WHY:          spec STD-002 G11b NOT-UNLISTED: the page must cover what the code says it took.
    RUNS WHEN:    _unlisted(), per line.
    PARAMS:       rel: file path; no: line number; text: the line; ctx: _context().
    RETURNS:      finding or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    why = _foreign_holder(text, ctx) or _foreign_licence(text, ctx) or _foreign_source(text, ctx)
    return _f("NOT-UNLISTED", rel, no, why) if why else None


def _foreign_holder(text: str, ctx: Dict[str, Any]) -> Optional[str]:
    """WHAT:       why a copyright line names a holder who is neither the owner nor on the page, or None.
    WHY:          spec STD-002 G11b NOT-UNLISTED (copyright lines); split out of _line_finding (C7).
    RUNS WHEN:    _line_finding().
    PARAMS:       text: one line; ctx: _context().
    RETURNS:      reason or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    for m in COPYRIGHT.finditer(text):
        holder = _holder(m)
        mine = bool(ctx["owner"]) and (ctx["owner"] in holder or holder in ctx["owner"])
        if holder and not mine and holder not in ctx["page"]:
            return f"copyright of '{holder}' is not credited in the notices page"
    return None


def _foreign_licence(text: str, ctx: Dict[str, Any]) -> Optional[str]:
    """WHAT:       why an SPDX header names a licence other than the repository's that the page does not list, or None.
    WHY:          spec STD-002 G11b NOT-UNLISTED (SPDX ids); split out of _line_finding (C7).
    RUNS WHEN:    _line_finding().
    PARAMS:       text: one line; ctx: _context().
    RETURNS:      reason or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    for m in SPDX.finditer(text):
        if LICENCE_SUFFIX.sub("", m.group("id")) != ctx["licence"] and m.group("id") not in ctx["page"]:
            return f"licence {m.group('id')} is not in the notices page"
    return None


def _foreign_source(text: str, ctx: Dict[str, Any]) -> Optional[str]:
    """WHAT:       why a "copied / adapted / ported / vendored / taken from <url>" line names a source not on the
                  page, or None.
    WHY:          spec STD-002 G11b NOT-UNLISTED (provenance lines); split out of _line_finding (C7).
    RUNS WHEN:    _line_finding().
    PARAMS:       text: one line; ctx: _context().
    RETURNS:      reason or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    for m in PROVENANCE.finditer(text):
        if _url_key(m.group("url")) not in ctx["sources"]:
            return f"source {m.group('url')} is not in the notices page"
    return None


def _files(root: Path) -> List[str]:
    """WHAT:       the repository's files, relative to the root: git ls-files in a git repository, else a walk.
    WHY:          only what ships is checked; ignored and generated folders are not.
    RUNS WHEN:    _unlisted().
    PARAMS:       root: repository root.
    RETURNS:      sorted relative paths with "/".
    AFFECTS:      starts a read-only `git ls-files` process in a git repository.
    CAUTION:      when git refuses the folder (for example an ownership check), the walk also reads untracked files.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    if (root / ".git").exists():
        r = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            return sorted(p for p in r.stdout.split("\0") if p)
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                  if p.is_file() and not SKIP_DIRS & set(p.relative_to(root).parts))


def _read(path: Path) -> Optional[str]:
    """WHAT:       a file's text, or None when it is binary, too large or unreadable.
    WHY:          what is not read is counted, never silently passed.
    RUNS WHEN:    _unlisted().
    PARAMS:       path: file.
    RETURNS:      text or None.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _unlisted(root: Path, page_rel: str, ctx: Dict[str, Any], counts: Dict[str, int]) -> Iterator[Finding]:
    """WHAT:       NOT-UNLISTED over every file except the page and the root licence file; counts files read.
    WHY:          spec STD-002 G11b NOT-UNLISTED, EC-B4.
    RUNS WHEN:    check().
    PARAMS:       root: repository root; page_rel: the page's relative path; ctx: _context(); counts: updated.
    RETURNS:      findings, one per line at most.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    for rel in _files(root):
        if rel == page_rel or ("/" not in rel and OWN_FILES.match(rel)):
            continue
        text = _read(root / rel)
        if text is None:
            counts["files_not_read"] += 1
            continue
        counts["files_read"] += 1
        for no, line in enumerate(text.splitlines(), 1):
            found = _line_finding(rel, no, line, ctx)
            if found:
                yield found


# --- entry points --------------------------------------------------------------------------------------------------

def check(root: Path, notices: Optional[Path] = None, today: Optional[dt.date] = None) -> Dict[str, Any]:
    """WHAT:       NOT-ROW, NOT-CREDIT, NOT-TEXT, NOT-SHARE and NOT-UNLISTED for a repository.
    WHY:          one call for the CLI, the skill and the tests.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: repository root; notices: the page (default <root>/THIRD_PARTY_NOTICES.md); today: the day of
                  the check (tests fix it).
    RETURNS:      {"verdict": PASS | BLOCK, "findings", "counts": {rows, copied, idea, files_read, files_not_read}}.
    RAISES:       ValueError when the page is missing or has no table with the four columns.
    TEST:         tests/test_notices_check.py::test_good_notices_pass_and_count
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    page = notices or root / DEFAULT_PAGE
    if not page.is_file():
        raise ValueError(f"{page}: no notices page")
    text = page.read_text(encoding="utf-8")
    lines = text.splitlines()
    cols, rows, end = _table(lines)
    sections, today = _sections(lines[end:]), today or dt.date.today()
    rel = page.resolve().relative_to(root.resolve()).as_posix() if page.resolve().is_relative_to(root.resolve()) \
        else page.name
    counts = {"rows": len(rows), "copied": 0, "idea": 0, "files_read": 0, "files_not_read": 0}
    findings: List[Finding] = []
    for no, cells in rows:
        row, problems = _row(cells, cols, today)
        if row is None:
            findings.append(_f("NOT-ROW", rel, no, "; ".join(problems)))
            continue
        counts[row["kind"]] += 1
        findings += _row_findings(row, sections, rel, no)
    findings += list(_unlisted(root, rel, _context(root, text), counts))
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "counts": counts}


def _summary(r: Dict[str, Any]) -> str:
    """WHAT:       the last line of the text report: verdict, rows and what was not read.
    WHY:          a PASS must show what it did not check.
    RUNS WHEN:    main().
    PARAMS:       r: check() result.
    RETURNS:      one line.
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    c = r["counts"]
    return (f"{r['verdict']} | rows {c['rows']} (copied {c['copied']}, idea {c['idea']}) | files read "
            f"{c['files_read']} | not read {c['files_not_read']} | upstream commits and licence facts: not checked")


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check the notices page of a repository and print the report.
    WHY:          the skill, CI and a person run the same gate.
    RUNS WHEN:    `python tk_notices_check.py [--root .] [--notices PAGE] [--today YYYY-MM-DD] [--json]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 no page or no table with the four columns.
    AFFECTS:      stdout / stderr.
    TEST:         tests/test_notices_check.py::test_no_notices_or_no_table_exits_2
    CHANGED:      2026-12-09 · LilCheesy · notices check · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen notices gate (offline)")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--notices", type=Path, help=f"the credit page (default {DEFAULT_PAGE})")
    ap.add_argument("--today", type=dt.date.fromisoformat, help="day of the check (default: today)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.root, a.notices, a.today)
    except ValueError as e:
        print(f"NOT RUN: {e}", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.json:
        print(json.dumps(r, indent=1))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}:{f['line'] or '-'}: {f['why']}")
        print(_summary(r))
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
