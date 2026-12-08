#!/usr/bin/env python3
"""Release gate: the changelog, the version, the release plan and its rollback are checked by rule, not by eye.

WHAT:       Reads the project version (package.json, pyproject.toml [project] / [tool.poetry], or VERSION), the
            CHANGELOG.md (Keep a Changelog headings, SemVer, dates) and, when a release is happening, the release plan
            (docs/releases/<version>.md or --plan): its sections, the version it names, a watch window, a rollback
            command with a rehearsal or an owner waiver, and a compatibility or undo line when the release carries a
            migration. With --base it compares against the previous release: version going back, breaking commits.
WHY:        Code standard spec STD-002 G10a (approved 08/12/2026, owner decisions Q46-Q50; Q49: no rollback evidence
            blocks unless the owner signs a waiver). A release note written from memory and a rollback nobody tried
            are the two ways a release goes wrong without anyone noticing.
RUNS WHEN:  tk-release, before asking for release approval, and in CI on release branches:
            `python .trust-kitchen/scripts/tk_release_check.py [--root .] [--base <last release>] [--plan FILE] [--json]`.
AFFECTS:    Reads files and runs read-only git commands (rev-parse, show, diff, log). Prints the report; exit 0 PASS ·
            1 BLOCK · 2 nothing checked (no version file).
CAUTION:    Checks that the release is described, planned and reversible on paper; it does not deploy or roll back
            anything. Numbers in the plan (watch window, thresholds) are the project's own, declared with tk-limits.
TEST:       tests/test_release_check.py
CHANGED:    2026-12-08 · LilCheesy · release role · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SEMVER = re.compile(r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
                    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
HEADING = re.compile(r"^## \[(?P<name>[^\]]+)\](?:\s+-\s+(?P<date>\S+))?\s*$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
BULLET = re.compile(r"^\s*[-*]\s+\S")
UNRELEASED = "Unreleased"
KINDS = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")  # Keep a Changelog 1.1.0
VERSION_FILES = ("package.json", "pyproject.toml", "VERSION")
TOML_SECTIONS = ("project", "tool.poetry")
TOML_VERSION = re.compile(r"^version\s*=\s*[\"'](?P<v>[^\"']+)[\"']")
PLAN_DIR = "docs/releases"
PLAN_SECTIONS = ("Scope", "Steps", "Health check", "Rollback", "Watch")
DURATION = re.compile(r"\b\d+\s*(?:s|sec|seconds?|m|min|mins|minutes?|h|hours?|d|days?)\b", re.I)
COMMAND = re.compile(r"`[^`\n]+`")
REHEARSED = re.compile(r"^Rehearsed:\s*(?P<date>\S+)\s*(?:[—–-]+\s*(?P<result>.*?))?\s*$", re.M)
WAIVER = re.compile(r"^Waiver:\s*(?P<text>.*?)\s*$", re.M)
WAIVER_PARTS = re.compile(r"^(?P<who>[^,]*?\S),\s*(?P<date>\d{4}-\d{2}-\d{2})\s*[—–-]+\s*(?P<why>\S.*)$")
FAILED = re.compile(r"\bFAIL(?:ED)?\b")  # upper case on purpose: "failover tested" is not a failure
BREAKING_COMMIT = re.compile(r"^\w+(?:\([^)]*\))?!:|^BREAKING[ -]CHANGE:", re.M)
MIGRATION = re.compile(r"(?:^|/)(?:migrations?|alembic|db/migrate)/|(?:^|/)migrat[^/]*/.*\.sql$", re.I)
COMPAT = re.compile(r"^(?:Backward compatible|Undo):\s*\S", re.M | re.I)
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2
H2 = "## "  # a plan or changelog section heading
QUOTE_CHARS = 80  # how much of a failed rehearsal result a finding repeats


def _f(rule: str, file: str, why: str) -> Dict[str, str]:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields.
    RUNS WHEN:    every rule.
    PARAMS:       rule: REL-* id; file: path relative to the root; why: the reason.
    RETURNS:      finding dict.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    return {"rule": rule, "file": file, "why": why}


def _git(root: Path, *args: str) -> Optional[str]:
    """WHAT:       stdout of a read-only git command, or None when it fails.
    WHY:          the version, breaking and migration rules compare with the last release.
    RUNS WHEN:    _release_facts().
    PARAMS:       root: repository; args: git arguments.
    RETURNS:      text or None.
    AFFECTS:      starts a git process in root (read-only: rev-parse, show, diff, log); writes nothing.
    SECURITY:     argument list, no shell; read-only commands only.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else None


def _toml_version(text: str) -> Optional[str]:
    """WHAT:       `version = "..."` from the [project] or [tool.poetry] table of a pyproject.toml.
    WHY:          stdlib only (tomllib is not in Python 3.10); the version line is all this gate needs.
    RUNS WHEN:    _version_in().
    PARAMS:       text: pyproject.toml.
    RETURNS:      the version, or None.
    CAUTION:      a dynamic version (set by a build tool) is not read: the project then has no version here.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s.strip("[] ")
            continue
        m = TOML_VERSION.match(s)
        if m and section in TOML_SECTIONS:
            return m.group("v")
    return None


def _version_in(name: str, text: str) -> Optional[str]:
    """WHAT:       the version written in one version file.
    WHY:          the same reader serves the working tree and the base commit.
    RUNS WHEN:    _read_version(), _release_facts().
    PARAMS:       name: file name (one of VERSION_FILES); text: its content.
    RETURNS:      the version, or None when the file has none.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    if name == "package.json":
        try:
            v = json.loads(text).get("version")
        except (ValueError, AttributeError):
            return None
        return v if isinstance(v, str) and v else None
    if name == "pyproject.toml":
        return _toml_version(text)
    return text.strip() or None


def _read_version(root: Path) -> Optional[Tuple[str, str]]:
    """WHAT:       (version file name, version) of the project, first of VERSION_FILES that has one.
    WHY:          the changelog and the plan are checked against the version the project ships.
    RUNS WHEN:    check().
    PARAMS:       root: project root.
    RETURNS:      tuple, or None (nothing to check: exit 2).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    for name in VERSION_FILES:
        p = root / name
        if p.is_file():
            v = _version_in(name, p.read_text(encoding="utf-8", errors="replace"))
            if v:
                return name, v
    return None


def _semver(v: Optional[str]) -> Optional[Tuple[Any, ...]]:
    """WHAT:       a sort key for a SemVer 2.0.0 version (a pre-release sorts before its release), or None.
    WHY:          "descending", "went back" and "major bump" are SemVer questions, not string ones.
    RUNS WHEN:    changelog order, version and breaking rules.
    PARAMS:       v: version text.
    RETURNS:      (major, minor, patch, release flag, pre-release ids), or None when not SemVer.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    m = SEMVER.match(v or "")
    if not m:
        return None
    pre = m.group("pre")
    ids = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")) if pre else ()
    return int(m.group("major")), int(m.group("minor")), int(m.group("patch")), 0 if pre else 1, ids


def _date(text: Optional[str]) -> Optional[dt.date]:
    """WHAT:       a YYYY-MM-DD date, or None when the text is not one.
    WHY:          changelog and rehearsal dates must be real days.
    RUNS WHEN:    changelog and rollback rules.
    PARAMS:       text: candidate date.
    RETURNS:      date or None.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    if not text or not ISO_DATE.match(text):
        return None
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        return None


def _parse_changelog(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """WHAT:       the "## [...]" sections of a changelog (name, date, line, ### kinds, bullet count, body) and the
                  "## " headings that are not version headings.
    WHY:          one reading of the file for every changelog check.
    RUNS WHEN:    _changelog_faults(), _breaking_faults().
    PARAMS:       text: CHANGELOG.md.
    RETURNS:      (sections in file order, reasons for bad headings).
    CAUTION:      lines under a bad heading belong to no section (they are reported through the heading).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    sections: List[Dict[str, Any]] = []
    bad: List[str] = []
    cur: Optional[Dict[str, Any]] = None
    for no, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            m = HEADING.match(line)
            cur = {"name": m.group("name"), "date": m.group("date"), "line": no, "kinds": [], "bullets": 0,
                   "body": []} if m else None
            if cur:
                sections.append(cur)
            else:
                bad.append(f"line {no}: {line.strip()!r} is not '## [Unreleased]' or '## [X.Y.Z] - YYYY-MM-DD'")
        elif cur is not None:
            cur["body"].append(line)
            cur["kinds"] += [line[4:].strip()] if line.startswith("### ") else []
            cur["bullets"] += bool(BULLET.match(line))
    return sections, bad


def _section_faults(s: Dict[str, Any], today: dt.date) -> List[str]:
    """WHAT:       what is wrong with one released section: SemVer, date, unknown ### kinds, no entry.
    WHY:          each released version must say when it shipped and what changed, in the shared vocabulary.
    RUNS WHEN:    _changelog_faults(), per released section.
    PARAMS:       s: section from _parse_changelog(); today: the day of the check.
    RETURNS:      reasons, one per fault.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    out: List[str] = []
    where = f"line {s['line']}: [{s['name']}]"
    if not _semver(s["name"]):
        out.append(f"{where} is not a SemVer version")
    day = _date(s["date"])
    if s["date"] is None:
        out.append(f"{where} has no date")
    elif day is None:
        out.append(f"{where} date {s['date']!r} is not YYYY-MM-DD")
    elif day > today:
        out.append(f"{where} is dated in the future ({s['date']})")
    unknown = [k for k in s["kinds"] if k not in KINDS]
    if unknown:
        out.append(f"{where} has sections {unknown} outside {KINDS}")
    if not s["bullets"]:
        out.append(f"{where} lists no change")
    return out


def _changelog_faults(text: str, version: str, today: dt.date) -> List[str]:
    """WHAT:       every REL-CHANGELOG reason for a changelog: headings, sections, duplicates, order, current version.
    WHY:          the changelog is the release's public record; a wrong one is worse than none.
    RUNS WHEN:    check().
    PARAMS:       text: CHANGELOG.md; version: the project version; today: the day of the check.
    RETURNS:      reasons, one per fault (a duplicate is not also reported as out of order).
    TEST:         tests/test_release_check.py::test_each_changelog_fault_is_blocked
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    sections, out = _parse_changelog(text)
    seen: set = set()
    prev: Optional[Tuple[Any, ...]] = None
    for s in (x for x in sections if x["name"] != UNRELEASED):
        out += _section_faults(s, today)
        key = _semver(s["name"])
        if s["name"] in seen:
            out.append(f"line {s['line']}: [{s['name']}] appears twice")
        elif key and prev and key > prev:
            out.append(f"line {s['line']}: [{s['name']}] is newer than the section above it (newest first)")
        seen.add(s["name"])
        prev = key or prev
    if version not in seen:
        out.append(f"the current version {version} has no section")
    return out


def _plan_sections(text: str) -> Dict[str, str]:
    """WHAT:       "## " heading → body of a release plan.
    WHY:          the plan rules look into named sections.
    RUNS WHEN:    _plan_faults().
    PARAMS:       text: plan markdown.
    RETURNS:      dict.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    out: Dict[str, str] = {}
    name = None
    for line in text.splitlines():
        if line.startswith(H2):
            name = line[len(H2):].strip()
            out[name] = ""
        elif name is not None:
            out[name] += line + "\n"
    return out


def _rehearsal_faults(m: "re.Match[str]", today: dt.date) -> List[str]:
    """WHAT:       what is wrong with a "Rehearsed: <date> — <result>" line.
    WHY:          Q49: a rollback counts as tried only with a real past date and a result that is not a failure.
    RUNS WHEN:    _rollback_faults().
    PARAMS:       m: REHEARSED match; today: the day of the check.
    RETURNS:      reasons.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    day, result = _date(m.group("date")), (m.group("result") or "").strip()
    out: List[str] = []
    if day is None or day > today:
        out.append(f"rehearsal date {m.group('date')!r} is not a past YYYY-MM-DD")
    if not result:
        out.append("rehearsal has no result ('Rehearsed: <date> - <what happened>')")
    elif FAILED.search(result):
        out.append(f"rehearsal failed: {result[:QUOTE_CHARS]}")
    return out


def _rollback_faults(body: str, today: dt.date) -> List[str]:
    """WHAT:       every REL-ROLLBACK reason for the Rollback section of a plan.
    WHY:          Q49 (owner, 08/12/2026): no rollback evidence blocks the release unless the owner signs a waiver.
    RUNS WHEN:    _plan_faults().
    PARAMS:       body: text of the Rollback section; today: the day of the check.
    RETURNS:      reasons.
    CAUTION:      when a Rehearsed line exists it decides alone: a waiver does not cover a failed rehearsal.
    TEST:         tests/test_release_check.py::test_each_plan_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    out = [] if COMMAND.search(body) else ["Rollback names no command (write it in backticks)"]
    rehearsed, waiver = REHEARSED.search(body), WAIVER.search(body)
    if rehearsed:
        return out + _rehearsal_faults(rehearsed, today)
    if not waiver:
        return out + ["no 'Rehearsed: <date> - <result>' and no 'Waiver: <who>, <date> - <reason>'"]
    parts = WAIVER_PARTS.match(waiver.group("text"))
    day = _date(parts.group("date")) if parts else None
    if day is None or day > today:
        out.append(f"waiver {waiver.group('text')!r} needs '<who>, <past YYYY-MM-DD> - <reason>'")
    return out


def _plan_faults(text: str, version: str, today: dt.date, migration: bool) -> List[Tuple[str, str]]:
    """WHAT:       REL-PLAN, REL-ROLLBACK and REL-MIGRATION (rule, reason) pairs for one release plan.
    WHY:          a release needs scope, steps, a deep health check, a tried rollback and a watch window.
    RUNS WHEN:    check(), when a plan is required or present.
    PARAMS:       text: plan; version: the version released; today: the day of the check; migration: the release
                  diff touches a migration.
    RETURNS:      list of (rule, reason).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    secs = _plan_sections(text)
    out: List[Tuple[str, str]] = []
    missing = [s for s in PLAN_SECTIONS if s not in secs]
    if missing:
        out.append(("REL-PLAN", f"missing sections: {', '.join(missing)}"))
    if not re.search(rf"(?<![\d.]){re.escape(version)}(?!\.?\d)", text):
        out.append(("REL-PLAN", f"the plan does not name the version {version}"))
    if "Watch" in secs and not DURATION.search(secs["Watch"]):
        out.append(("REL-PLAN", "Watch gives no time window (e.g. '60 min after release')"))
    if "Rollback" in secs:
        out += [("REL-ROLLBACK", why) for why in _rollback_faults(secs["Rollback"], today)]
    if migration and not COMPAT.search(text):
        out.append(("REL-MIGRATION", "the release changes a migration: add 'Backward compatible: ...' or 'Undo: ...'"))
    return out


def _release_facts(root: Path, base: str, vfile: str, version: str) -> Dict[str, Any]:
    """WHAT:       what changed since `base`: the base version, bump, migration files, commit messages, REL-VERSION.
    WHY:          the version, plan, breaking and migration rules depend on the previous release.
    RUNS WHEN:    check() with a base.
    PARAMS:       root: repository; base: git ref of the last release; vfile: version file name (package.json,
                  pyproject.toml or VERSION); version: the current version.
    RETURNS:      {"findings", "base_version", "bumped", "migration", "messages"}; an unreadable base gives one
                  REL-VERSION finding (not checked is not clean) and no other facts.
    CAUTION:      the diff is base → working tree of tracked files; a new file must be added (git add) to count.
    TEST:         tests/test_release_check.py::test_downgrade_and_unreadable_base_are_reported
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    if _git(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}") is None:
        return {"findings": [_f("REL-VERSION", vfile, f"cannot read base {base!r}: version history not checked")]}
    old_text = _git(root, "show", f"{base}:{vfile}")
    old = _version_in(vfile, old_text) if old_text is not None else None
    findings = []
    if _semver(old) and _semver(version) and _semver(version) < _semver(old):
        findings.append(_f("REL-VERSION", vfile, f"version goes back from {old} to {version}"))
    names = (_git(root, "diff", "--name-only", base) or "").split("\n")
    return {"findings": findings, "base_version": old, "bumped": old != version,
            "migration": any(MIGRATION.search(n) for n in names if n),
            "messages": (_git(root, "log", "--format=%B%x00", f"{base}..HEAD") or "").split("\0")}


def _breaking_faults(changelog: str, facts: Dict[str, Any], version: str) -> List[str]:
    """WHAT:       REL-BREAKING reasons: a breaking commit with no BREAKING line in the new sections, or a bump that
                  is not major (minor is enough below 1.0.0).
    WHY:          users must be told, and the version number must say it, when a release breaks them.
    RUNS WHEN:    check() with a base.
    PARAMS:       changelog: CHANGELOG.md; facts: _release_facts(); version: the current version.
    RETURNS:      reasons.
    TEST:         tests/test_release_check.py::test_breaking_commit_needs_a_line_and_a_major_bump
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    if not any(BREAKING_COMMIT.search(m.strip()) for m in facts.get("messages", [])):
        return []
    old = _semver(facts.get("base_version"))
    return _breaking_line_faults(changelog, old) + _bump_faults(facts, version, old)


def _breaking_line_faults(changelog: str, old: Optional[Tuple[Any, ...]]) -> List[str]:
    """WHAT:       the reason when no changelog section newer than the base (or Unreleased) has a BREAKING line.
    WHY:          users read the changelog, not the commits; a breaking change must be said there.
    RUNS WHEN:    _breaking_faults(), when a breaking commit exists.
    PARAMS:       changelog: CHANGELOG.md; old: SemVer key of the base version, or None.
    RETURNS:      zero or one reason.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    sections, _ = _parse_changelog(changelog)
    fresh = [s for s in sections if s["name"] == UNRELEASED or (old and (_semver(s["name"]) or ()) > old)]
    out = [] if any("BREAKING" in "\n".join(s["body"]) for s in fresh) else [
        "a commit since the base is breaking ('type!:' or 'BREAKING CHANGE:') but no new changelog line says BREAKING"]
    return out


def _bump_faults(facts: Dict[str, Any], version: str, old: Optional[Tuple[Any, ...]]) -> List[str]:
    """WHAT:       the reason when a breaking release does not raise the major number (the minor one below 1.0.0).
    WHY:          SemVer item 8 (major for incompatible changes) and item 4 (anything may change below 1.0.0).
    RUNS WHEN:    _breaking_faults(), when a breaking commit exists.
    PARAMS:       facts: _release_facts(); version: the current version; old: SemVer key of the base version.
    RETURNS:      zero or one reason.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    new = _semver(version)
    if not (facts.get("bumped") and old and new):
        return []
    part = 1 if old[0] == 0 else 0  # below 1.0.0 the minor number carries breaking changes (SemVer item 4)
    if new[part] <= old[part] and new[0] == old[0]:
        return [f"breaking release {facts['base_version']} -> {version} does not raise the "
                f"{'minor' if part else 'major'} number"]
    return []


def _plan_path(root: Path, version: str, plan: Optional[Path], bumped: bool) -> Tuple[Optional[Path], bool]:
    """WHAT:       which plan file to check, and whether one is required.
    WHY:          an explicit --plan or a version bump requires a plan; an existing default plan is always checked.
    RUNS WHEN:    check().
    PARAMS:       root: project root; version: current version; plan: --plan or None; bumped: version changed since
                  the base.
    RETURNS:      (path or None, required).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    if plan is not None:
        return (plan if plan.is_absolute() else root / plan), True
    default = root / PLAN_DIR / f"{version}.md"
    return (default if default.is_file() or bumped else None), bumped


def _rel(root: Path, p: Path) -> str:
    """WHAT:       a path relative to the root when it is inside it, else as given.
    WHY:          findings name the file the reader must open.
    RUNS WHEN:    check().
    PARAMS:       root: project root; p: path.
    RETURNS:      posix path text.
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(p)


def check(root: Path, base: Optional[str] = None, plan: Optional[Path] = None,
          today: Optional[dt.date] = None) -> Dict[str, Any]:
    """WHAT:       every REL-* rule on one project.
    WHY:          one call for the CLI, the skill and the tests.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: project root; base: git ref of the last release or None; plan: explicit plan file or None;
                  today: the day of the check (default today; tests fix it).
    RETURNS:      {"verdict": PASS | BLOCK | NOT_RUN, "findings", "version", "plan"}; NOT_RUN when there is no
                  version file.
    TEST:         tests/test_release_check.py::test_complete_project_passes
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    today = today or dt.date.today()
    found = _read_version(root)
    if found is None:
        return {"verdict": "NOT_RUN", "findings": [], "version": None, "plan": None}
    vfile, version = found
    findings, text = _changelog_findings(root, version, today)
    facts = _release_facts(root, base, vfile, version) if base else {}
    findings += facts.get("findings", [])
    findings += [_f("REL-BREAKING", "CHANGELOG.md", why) for why in _breaking_faults(text, facts, version)]
    plan_findings, path = _plan_findings(root, version, plan, facts, today)
    findings += plan_findings
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "version": version,
            "plan": _rel(root, path) if path is not None else None}


def _changelog_findings(root: Path, version: str, today: dt.date) -> Tuple[List[Dict[str, str]], str]:
    """WHAT:       REL-CHANGELOG findings for the project's CHANGELOG.md, and its text ("" when missing).
    WHY:          a missing changelog is one finding; a present one is checked rule by rule.
    RUNS WHEN:    check().
    PARAMS:       root: project root; version: the current version; today: the day of the check.
    RETURNS:      (findings, changelog text).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    cl = root / "CHANGELOG.md"
    if not cl.is_file():
        return [_f("REL-CHANGELOG", "CHANGELOG.md", "no CHANGELOG.md")], ""
    text = cl.read_text(encoding="utf-8", errors="replace")
    return [_f("REL-CHANGELOG", "CHANGELOG.md", why) for why in _changelog_faults(text, version, today)], text


def _plan_findings(root: Path, version: str, plan: Optional[Path], facts: Dict[str, Any],
                   today: dt.date) -> Tuple[List[Dict[str, str]], Optional[Path]]:
    """WHAT:       REL-PLAN / REL-ROLLBACK / REL-MIGRATION findings for the release plan, and the plan path used.
    WHY:          a required plan that is missing is one finding; a present plan is checked rule by rule.
    RUNS WHEN:    check().
    PARAMS:       root: project root; version: the current version; plan: --plan or None; facts: _release_facts()
                  ({} without a base); today: the day of the check.
    RETURNS:      (findings, plan path or None).
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    path, required = _plan_path(root, version, plan, bool(facts.get("bumped")))
    if path is not None and path.is_file():
        return [_f(rule, _rel(root, path), why) for rule, why in
                _plan_faults(path.read_text(encoding="utf-8", errors="replace"), version, today,
                             bool(facts.get("migration")))], path
    if required:
        return [_f("REL-PLAN", _rel(root, path), f"release {version} has no plan (expected this file)")], path
    return [], path


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check one project's release and print the verdict (text, or JSON with --json).
    WHY:          the release owner runs it before asking for approval; CI runs it on release branches.
    RUNS WHEN:    `python tk_release_check.py [--root .] [--base REF] [--plan FILE] [--json]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 no version file (nothing checked).
    AFFECTS:      stdout / stderr only.
    TEST:         tests/test_release_check.py::test_no_version_file_exits_2
    CHANGED:      2026-12-08 · LilCheesy · release role · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen release gate")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--base", help="git ref of the last release (enables version, breaking and migration rules)")
    ap.add_argument("--plan", type=Path, help=f"release plan (default {PLAN_DIR}/<version>.md)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    r = check(a.root, a.base, a.plan)
    if r["verdict"] == "NOT_RUN":
        print(f"nothing checked: no version in {', '.join(VERSION_FILES)} under {a.root}", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}: {f['why']}")
        print(f"{r['verdict']} | version {r['version']} | plan {r['plan'] or 'none'} | history "
              f"{'checked against ' + a.base if a.base else 'not checked (no --base)'}")
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
