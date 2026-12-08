#!/usr/bin/env python3
"""Dependency gate: third-party packages are checked offline for pins, locks, licences and known flaws.

WHAT:       Finds the Python (requirements*.txt, pyproject.toml, uv.lock, poetry.lock) and npm (package.json,
            package-lock.json) manifests of a repository and reports DEP-PIN (a direct dependency neither pinned nor
            locked), DEP-LOCK (declared but missing from the lockfile), DEP-LICENSE (licence not allowed and not
            waived) and DEP-VULN (the locked version is inside an OSV advisory range). Can write a CycloneDX SBOM.
WHY:        Code standard spec STD-002 G11a (approved 09/12/2026; Q54 licence tiers, Q55 licences only from files
            that state them). A dependency is code with your permissions that nobody on the team wrote.
RUNS WHEN:  tk-dependencies, when a change touches a manifest or a lockfile, and before a release:
            `python .trust-kitchen/scripts/tk_deps_check.py [--root .] [--advisories osv.json] [--sbom bom.json]
            [--installed] [--policy .trust-kitchen/licenses.json] [--sbom-out out.json] [--json]`.
AFFECTS:    Reads files; with --installed reads installed package metadata; writes only the --sbom-out file. Prints
            the report; exit 0 PASS · 1 BLOCK · 2 nothing checked (no manifest) or an input file is unreadable.
CAUTION:    Offline on purpose: known flaws come only from the advisory files given (OSV records or osv-scanner
            output), never from memory, so an empty or old file finds nothing. A lockfile covers only the manifests
            of its own folder. Licence tiers and the allow list are the project's decision, not legal advice.
            Typosquatting and maintainer changes are not checked.
TEST:       tests/test_deps_check.py
CHANGED:    2026-12-09 · LilCheesy · dependency check · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

PYPI, NPM = "PyPI", "npm"  # OSV ecosystem names
MANIFESTS = {"package.json": NPM, "pyproject.toml": PYPI}
LOCKFILES = {"package-lock.json": NPM, "uv.lock": PYPI, "poetry.lock": PYPI}
REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.txt$")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages", "dist", "build", ".tox"}
DEFAULT_POLICY = ".trust-kitchen/licenses.json"
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2

REQ_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[^;]*)")
PY_EXACT = re.compile(r"^===?\s*[^\s,*<>=~]+$")  # "!" allowed: epochs (1!2.0); "!=" cannot follow "=="
NPM_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
TOML_HEADER = re.compile(r"^\s*\[(?P<array>\[)?\s*(?P<name>[^\]]+?)\s*\]\]?\s*(?:#.*)?$")
TOML_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'")
DEPS_KEY = re.compile(r"^\s*dependencies\s*=")
TOML_PAIR = re.compile(r"^\s*(?P<k>[A-Za-z0-9_.\"'-]+)\s*=\s*(?P<v>.+?)\s*$")
WAIVER_PARTS = re.compile(r"^(?P<who>[^,]*?\S),\s*(?P<date>\d{4}-\d{2}-\d{2})\s*[—–-]+\s*(?P<why>\S.*)$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SELF_SOURCE = re.compile(r"\b(?:editable|virtual)\s*=")  # uv.lock: the project itself, not a dependency

PERMISSIVE = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "Apache-2.0", "ISC", "PSF-2.0", "Zlib", "Unlicense",
              "CC0-1.0", "BSL-1.0"}
WEAK_COPYLEFT = re.compile(r"^(?:LGPL-[\d.]+|MPL-2\.0|EPL-2\.0)$")
STRONG_COPYLEFT = re.compile(r"^(?:GPL-[\d.]+|AGPL-[\d.]+|SSPL-1\.0|EUPL-1\.2)$")
OP_PAD = 2  # an SPDX operator is written with one space on each side: " OR "
LICENCE_SUFFIX = re.compile(r"(?:-only|-or-later|\+)$")
# common free-text licence names (package metadata, classifiers) → SPDX id; anything else stays unknown
LICENCE_NAMES = {
    "mit": "MIT", "mit license": "MIT", "apache 2.0": "Apache-2.0", "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0", "apache license version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0", "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause", "isc license": "ISC", "python software foundation license": "PSF-2.0",
    "mozilla public license 2.0 mpl 2.0": "MPL-2.0", "the unlicense unlicense": "Unlicense",
    "gnu general public license v3 gplv3": "GPL-3.0", "gnu general public license v2 gplv2": "GPL-2.0",
    "gnu lesser general public license v3 lgplv3": "LGPL-3.0", "gnu affero general public license v3": "AGPL-3.0",
}

PEP440 = re.compile(
    r"^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d*))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d*))?(?:\+[a-z0-9.]+)?$", re.I)
PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
FINAL_RANK = 3        # a release with no pre-release sorts after rc
DEV_ONLY_RANK = -1    # 1.0.dev0 sorts before 1.0a1
SEMVER = re.compile(r"^v?(?P<core>\d+\.\d+\.\d+)(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
LOWEST = (-1,)        # a PEP 440 version with no post-release sorts before any .postN
BOTTOM, RANKED = 0, 1  # OSV "introduced": "0" (every version) sorts before any real version

Finding = Dict[str, Any]
Info = Callable[[str], Tuple[Optional[str], Optional[str]]]


def _f(rule: str, file: str, line: Optional[int], package: str, why: str) -> Finding:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields so the reader knows where and what to fix.
    RUNS WHEN:    every rule.
    PARAMS:       rule: rule id; file: path relative to the root; line: 1-based line or None; package: package name;
                  why: reason.
    RETURNS:      finding dict.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return {"rule": rule, "file": file, "line": line, "package": package, "why": why}


def _name(eco: str, name: str) -> str:
    """WHAT:       the comparable form of a package name: PEP 503 for PyPI, unchanged for npm.
    WHY:          `Flask_SQLAlchemy` and `flask-sqlalchemy` are one PyPI package; npm names are exact.
    RUNS WHEN:    readers, lock comparison, advisory matching.
    PARAMS:       eco: ecosystem; name: name as written.
    RETURNS:      normalised name.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return re.sub(r"[-_.]+", "-", name).lower() if eco == PYPI else name


def _line_of(text: str, needle: str) -> Optional[int]:
    """WHAT:       the 1-based number of the first line containing needle, or None.
    WHY:          JSON and TOML readers do not keep line numbers; the finding still points at the line.
    RUNS WHEN:    readers.
    PARAMS:       text: file text; needle: text to find.
    RETURNS:      line number or None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return next((no for no, line in enumerate(text.splitlines(), 1) if needle in line), None)


# --- readers: text → direct dependencies (eco, name, spec, line) or locked packages (name, version, licence) ------

def _requirements(text: str) -> List[Tuple[str, str, int]]:
    """WHAT:       (name, version spec, line) of each package line of a requirements file.
    WHY:          options (-r, -c, --hash, --index-url), URLs and comments are not packages; extras and markers are
                  dropped from the spec.
    RUNS WHEN:    _projects() for requirements*.txt.
    PARAMS:       text: file text.
    RETURNS:      entries in file order.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"\s+#.*$|^#.*$", "", raw).strip()
        m = REQ_LINE.match(line) if line and not line.startswith("-") and "://" not in line else None
        if m:
            out.append((m.group("name"), m.group("spec").strip(), no))
    return out


def _toml_sections(text: str) -> Iterator[Tuple[str, bool, List[Tuple[int, str]]]]:
    """WHAT:       (header, is array table, numbered lines) for each table of a TOML file; lines before the first
                  header come under "".
    WHY:          Python 3.10 has no tomllib; manifests and lockfiles only need tables, strings and arrays.
    RUNS WHEN:    pyproject and TOML lockfile readers.
    PARAMS:       text: TOML text.
    RETURNS:      sections in file order.
    CAUTION:      a header written inside a multi-line string would be read as a header; manifests do not do that.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    name, array, body = "", False, []
    for no, line in enumerate(text.splitlines(), 1):
        m = TOML_HEADER.match(line)
        if m:
            yield name, array, body
            name, array, body = m.group("name").strip(), bool(m.group("array")), []
        else:
            body.append((no, line))
    yield name, array, body


def _strings(text: str) -> List[str]:
    """WHAT:       the quoted strings of a TOML value, in order.
    WHY:          a dependency array holds quoted requirement strings.
    RUNS WHEN:    _project_deps(), _toml_value().
    PARAMS:       text: TOML text.
    RETURNS:      strings without quotes.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return [a if a or not b else b for a, b in TOML_STRING.findall(text)]


def _project_deps(body: List[Tuple[int, str]]) -> List[Tuple[str, str, int]]:
    """WHAT:       (name, spec, line) of `dependencies = [ ... ]` in the [project] table (one or many lines).
    WHY:          PEP 621 manifests declare runtime dependencies there.
    RUNS WHEN:    _pyproject().
    PARAMS:       body: numbered lines of the [project] table.
    RETURNS:      entries.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out, inside = [], False
    for no, line in body:
        start = DEPS_KEY.match(line)
        inside = inside or bool(start)
        if inside:
            value = line[start.end():] if start else line  # a requirement may contain "=" (">=2"): cut the key only
            out += [(m.group("name"), m.group("spec").strip(), no) for m in map(REQ_LINE.match, _strings(value)) if m]
            inside = "]" not in value
    return out


def _poetry_deps(body: List[Tuple[int, str]]) -> List[Tuple[str, str, int]]:
    """WHAT:       (name, spec, line) of each `name = "spec"` or `name = { version = "spec" }` in
                  [tool.poetry.dependencies], python excluded.
    WHY:          Poetry manifests declare dependencies as a table.
    RUNS WHEN:    _pyproject().
    PARAMS:       body: numbered lines of the table.
    RETURNS:      entries.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out = []
    for no, line in body:
        m = TOML_PAIR.match(line)
        if m and m.group("k").strip("\"'").lower() != "python":
            spec = _strings(m.group("v"))
            out.append((m.group("k").strip("\"'"), spec[0] if spec else "", no))
    return out


def _pyproject(text: str) -> List[Tuple[str, str, int]]:
    """WHAT:       direct dependencies of a pyproject.toml ([project] dependencies and [tool.poetry.dependencies]).
    WHY:          PEP 621 and Poetry projects are both common; either may hold the runtime dependencies.
    RUNS WHEN:    _projects().
    PARAMS:       text: file text.
    RETURNS:      (name, spec, line) entries.
    CAUTION:      optional dependency groups are not read.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out: List[Tuple[str, str, int]] = []
    for name, _, body in _toml_sections(text):
        if name == "project":
            out += _project_deps(body)
        elif name == "tool.poetry.dependencies":
            out += _poetry_deps(body)
    return out


def _package_json(text: str) -> List[Tuple[str, str, int]]:
    """WHAT:       (name, spec, line) of dependencies, devDependencies and optionalDependencies of a package.json.
    WHY:          development tools run on the developer's machine and in CI: they are dependencies too.
    RUNS WHEN:    _projects().
    PARAMS:       text: file text.
    RETURNS:      entries.
    RAISES:       ValueError when the file is not a JSON object.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json is not an object")
    groups = ("dependencies", "devDependencies", "optionalDependencies")
    return [(n, str(s), _line_of(text, f'"{n}"') or 0) for g in groups for n, s in (data.get(g) or {}).items()]


def _toml_lock(text: str) -> List[Tuple[str, str, Optional[str], Optional[int]]]:
    """WHAT:       (name, version, licence None, line) of each [[package]] of uv.lock or poetry.lock.
    WHY:          these lockfiles record versions but no licences (Q55: the licence comes from another source).
    RUNS WHEN:    _projects().
    PARAMS:       text: file text.
    RETURNS:      entries.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    entries = (_lock_entry(body, text) for name, array, body in _toml_sections(text) if array and name == "package")
    return [e for e in entries if e is not None]


def _lock_entry(body: List[Tuple[int, str]], text: str) -> Optional[Tuple[str, str, Optional[str], Optional[int]]]:
    """WHAT:       (name, version, None, line) of one [[package]] table, or None for the project itself
                  (uv.lock: source = { editable = ... } / { virtual = ... }) or a table with no name.
    WHY:          the project's own entry is not a dependency and has no licence to look up (found on review).
    RUNS WHEN:    _toml_lock(), per [[package]].
    PARAMS:       body: numbered lines of the table; text: whole file (for the line number).
    RETURNS:      entry or None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    pairs = [m for m in (TOML_PAIR.match(ln) for _, ln in body) if m]
    fields = {m.group("k"): (_strings(m.group("v")) or [""])[0] for m in pairs}
    source = next((m.group("v") for m in pairs if m.group("k") == "source"), "")
    if not fields.get("name") or SELF_SOURCE.search(source):
        return None
    return fields["name"], fields.get("version", ""), None, _line_of(text, f'name = "{fields["name"]}"')


def _npm_lock(text: str) -> List[Tuple[str, str, Optional[str], Optional[int]]]:
    """WHAT:       (name, version, licence, line) of each package of a package-lock.json (v1 "dependencies" or
                  v2 / v3 "packages"; the root entry "" is the project itself).
    WHY:          npm lockfiles from v2 carry the licence of every package (a Q55 source).
    RUNS WHEN:    _projects().
    PARAMS:       text: file text.
    RETURNS:      entries.
    RAISES:       ValueError when the file is not a JSON object.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package-lock.json is not an object")
    if isinstance(data.get("packages"), dict):
        items = [(path.rsplit("node_modules/", 1)[-1], meta) for path, meta in data["packages"].items()
                 if path and "node_modules/" in path]
    else:
        items = list((data.get("dependencies") or {}).items())
    return [(n, str(m.get("version", "")), m.get("license") if isinstance(m.get("license"), str) else None,
             _line_of(text, f'"node_modules/{n}"') or _line_of(text, f'"{n}"')) for n, m in items if isinstance(m, dict)]


# --- repository walk ---------------------------------------------------------------------------------------------

def _files(root: Path) -> List[Path]:
    """WHAT:       manifest and lockfile paths under root, outside SKIP_DIRS (installed packages, build output).
    WHY:          a monorepo has one manifest per project; vendored copies are not the project's own.
    RUNS WHEN:    check().
    PARAMS:       root: repository root.
    RETURNS:      sorted paths.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return sorted(p for p in root.rglob("*") if _wanted(p.name) and p.is_file()
                  and not SKIP_DIRS & set(p.relative_to(root).parts))


def _wanted(name: str) -> bool:
    """WHAT:       True for a manifest or lockfile name this gate reads.
    WHY:          one place lists the file names (MANIFESTS, LOCKFILES, REQUIREMENTS).
    RUNS WHEN:    _files().
    PARAMS:       name: file name.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return name in MANIFESTS or name in LOCKFILES or bool(REQUIREMENTS.match(name))


def _projects(root: Path) -> Dict[Path, Dict[str, Any]]:
    """WHAT:       per folder: direct dependencies {eco, name, spec, file, line} and locks {eco: [package dicts]}.
    WHY:          a lockfile covers the manifests of its own folder; rules work per folder.
    RUNS WHEN:    check().
    PARAMS:       root: repository root.
    RETURNS:      {folder: {"deps": [...], "locks": {...}}}.
    RAISES:       ValueError when a JSON manifest or lockfile is broken (exit 2: nothing reliable to say).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out: Dict[Path, Dict[str, Any]] = {}
    for p in _files(root):
        proj = out.setdefault(p.parent, {"deps": [], "locks": {}})
        rel, text = p.relative_to(root).as_posix(), p.read_text(encoding="utf-8", errors="replace")
        try:
            if p.name in LOCKFILES:
                eco = LOCKFILES[p.name]
                rows = _npm_lock(text) if eco == NPM else _toml_lock(text)
                proj["locks"].setdefault(eco, []).extend(
                    {"eco": eco, "name": n, "version": v, "license": lic, "file": rel, "line": ln} for n, v, lic, ln in rows)
            else:
                eco = MANIFESTS.get(p.name, PYPI)
                rows = _package_json(text) if eco == NPM else (_pyproject(text) if p.name in MANIFESTS
                                                               else _requirements(text))
                proj["deps"] += [{"eco": eco, "name": n, "spec": s, "file": rel, "line": ln} for n, s, ln in rows]
        except (ValueError, json.JSONDecodeError) as e:
            raise ValueError(f"{rel}: {e}") from e
    return out


# --- DEP-PIN / DEP-LOCK ------------------------------------------------------------------------------------------

def _exact(eco: str, spec: str) -> Optional[str]:
    """WHAT:       the pinned version when spec names exactly one version (`==1.2` / `===1.2`; npm `1.2.3`), else None.
    WHY:          a range installs a different version tomorrow; only an exact pin or a lockfile is reproducible.
    RUNS WHEN:    _pin_and_lock().
    PARAMS:       eco: ecosystem; spec: version spec as written.
    RETURNS:      version or None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    spec = spec.replace(" ", "")
    if eco == PYPI:
        return re.sub(r"^===?", "", spec) if PY_EXACT.match(spec) else None
    return spec.lstrip("v") if NPM_EXACT.match(spec) else None


def _pin_and_lock(proj: Dict[str, Any]) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    """WHAT:       DEP-LOCK for a declared package missing from its lockfile, DEP-PIN for one neither pinned nor
                  locked; and the packages to check further (locked ones, plus exact pins with no lockfile).
    WHY:          spec STD-002 G11a: the version that runs must be known before its licence or flaws can be.
    RUNS WHEN:    check(), per folder.
    PARAMS:       proj: {"deps", "locks"} of one folder.
    RETURNS:      (findings, packages).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    findings: List[Finding] = []
    packages = [pkg for rows in proj["locks"].values() for pkg in rows]
    for d in proj["deps"]:
        lock = proj["locks"].get(d["eco"])
        version = _exact(d["eco"], d["spec"])
        if lock is not None:
            if _name(d["eco"], d["name"]) not in {_name(d["eco"], p["name"]) for p in lock}:
                findings.append(_f("DEP-LOCK", d["file"], d["line"], d["name"],
                                   f"{d['name']} is declared but not in the {d['eco']} lockfile of this folder"))
        elif version is None:
            findings.append(_f("DEP-PIN", d["file"], d["line"], d["name"],
                               f"{d['name']} {d['spec'] or '(no version)'} is not pinned and no lockfile pins it"))
        else:
            packages.append({"eco": d["eco"], "name": d["name"], "version": version, "license": None,
                             "file": d["file"], "line": d["line"]})
    return findings, packages


# --- DEP-LICENSE -------------------------------------------------------------------------------------------------

def _spdx(raw: str) -> str:
    """WHAT:       one licence (no operator) → its SPDX id: free-text names via LICENCE_NAMES, `-only` /
                  `-or-later` / `+` dropped, `WITH <exception>` dropped.
    WHY:          policy and tiers are written per licence family.
    RUNS WHEN:    _allowed_one(), policy loading.
    PARAMS:       raw: licence text.
    RETURNS:      SPDX-like id (may be unknown to the tiers).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    base = re.split(r"\s+WITH\s+", raw.strip(), flags=re.I)[0].strip()
    named = LICENCE_NAMES.get(re.sub(r"[^a-z0-9.]+", " ", base.lower().replace("osi approved ::", "")
                                     .replace("license ::", "")).strip())
    return LICENCE_SUFFIX.sub("", named or base)


def _split_top(expr: str, op: str) -> List[str]:
    """WHAT:       expr split on op (" OR " / " AND ") outside parentheses, outer parentheses removed.
    WHY:          SPDX: AND binds tighter than OR; parentheses group.
    RUNS WHEN:    _allowed().
    PARAMS:       expr: licence expression; op: operator word.
    RETURNS:      parts (one part when op does not occur at depth 0).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")") and _balanced(expr[1:-1]):
        expr = expr[1:-1].strip()
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(expr):
        depth += (ch == "(") - (ch == ")")
        if depth == 0 and expr[i:i + len(op) + OP_PAD].upper() == f" {op} ":
            parts.append(expr[start:i])
            start = i + len(op) + OP_PAD
    return [p.strip() for p in parts + [expr[start:]]]


def _balanced(text: str) -> bool:
    """WHAT:       True when the parentheses of text never close more than they opened and end balanced.
    WHY:          "(A) OR (B)" must not lose its outer characters as if they were one group.
    RUNS WHEN:    _split_top().
    PARAMS:       text: expression without its outer pair.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    depth = 0
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0


def _tier(spdx: str) -> str:
    """WHAT:       "permissive", "weak", "strong" or "unknown" for one SPDX id (Q54 default tiers).
    WHY:          the tier decides whether a licence passes without an allow entry or a waiver.
    RUNS WHEN:    _allowed_one(), messages.
    PARAMS:       spdx: id after _spdx().
    RETURNS:      tier name.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if spdx in PERMISSIVE:
        return "permissive"
    if WEAK_COPYLEFT.match(spdx):
        return "weak copyleft"
    return "strong copyleft" if STRONG_COPYLEFT.match(spdx) else "unknown"


def _allowed(expr: str, allow: set) -> bool:
    """WHAT:       True when the licence expression may be used: OR needs one allowed side, AND needs all.
    WHY:          spec STD-002 G11a / Q54: "MIT OR GPL" lets you choose MIT; "MIT AND GPL" binds you to both.
    RUNS WHEN:    _licence_findings().
    PARAMS:       expr: licence expression; allow: SPDX ids the policy accepts beyond the permissive tier.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    alternatives = _split_top(expr, "OR")
    if len(alternatives) > 1:
        return any(_allowed(a, allow) for a in alternatives)
    both = _split_top(expr, "AND")
    if len(both) > 1:
        return all(_allowed(b, allow) for b in both)
    spdx = _spdx(both[0])
    return _tier(spdx) == "permissive" or spdx in allow


def _waived(name: str, policy: Dict[str, Any], today: dt.date) -> bool:
    """WHAT:       True when the policy holds a waiver for the package naming who, a real past date and why.
    WHY:          spec STD-002 G11a / Q54: an exception is a signed decision; a half-written one does not count.
    RUNS WHEN:    _licence_findings().
    PARAMS:       name: package name; policy: loaded policy; today: the day of the check.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    text = (policy.get("waivers") or {}).get(name)
    m = WAIVER_PARTS.match(text.strip()) if isinstance(text, str) else None
    if not m or not ISO_DATE.match(m.group("date")):
        return False
    try:
        return dt.date.fromisoformat(m.group("date")) <= today
    except ValueError:
        return False


def _licence_of(pkg: Dict[str, Any], sbom: Dict[Tuple[str, str], str], info: Optional[Info]) -> Tuple[str, Optional[str]]:
    """WHAT:       (source, licence) of a package: SBOM (name + version, then name), the lockfile, installed
                  metadata; ("none", None) when no source states one.
    WHY:          Q55: a licence comes only from a file that states it, never from the package name.
    RUNS WHEN:    _licence_findings().
    PARAMS:       pkg: package dict; sbom: {(name, version or ""): licence}; info: installed metadata reader or None.
    RETURNS:      (source name, licence expression or None).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    n = _name(pkg["eco"], pkg["name"])
    from_sbom = sbom.get((n, pkg["version"])) or sbom.get((n, ""))
    if from_sbom:
        return "sbom", from_sbom
    if pkg.get("license"):
        return "lock", pkg["license"]
    found = info(pkg["name"])[0] if info else None
    return ("installed", found) if found else ("none", None)


def _licence_findings(pkg: Dict[str, Any], ctx: Dict[str, Any]) -> List[Finding]:
    """WHAT:       DEP-LICENSE for one package when its licence is unknown or not allowed and not waived.
    WHY:          spec STD-002 G11a / Q54: copyleft and unknown licences block unless the project decided otherwise.
    RUNS WHEN:    check(), per package.
    PARAMS:       pkg: package dict (gets "license" and "license_source" set); ctx: {"sbom", "info", "allow",
                  "policy", "today", "sources"}.
    RETURNS:      zero or one finding.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    source, lic = _licence_of(pkg, ctx["sbom"], ctx["info"])
    ctx["sources"][source] += 1
    pkg["license"] = lic
    if (lic and _allowed(lic, ctx["allow"])) or _waived(pkg["name"], ctx["policy"], ctx["today"]):
        return []
    why = (f"{pkg['name']} {pkg['version']}: no licence source (give --sbom, or --installed)" if lic is None else
           f"{pkg['name']} {pkg['version']}: licence {lic!r} ({_tier(_spdx(lic))}) is not allowed by the policy")
    return [_f("DEP-LICENSE", pkg["file"], pkg["line"], pkg["name"], why + "; allow it or sign a waiver")]


# --- DEP-VULN ----------------------------------------------------------------------------------------------------

def _pep440(text: str) -> Optional[Tuple]:
    """WHAT:       a sortable form of a PEP 440 version (epoch, release, pre, post, dev), or None.
    WHY:          1.0rc1 < 1.0 < 1.0.post1 and 1!0.1 > 9.0; comparing digits alone gets these wrong.
    RUNS WHEN:    _order().
    PARAMS:       text: version.
    RETURNS:      tuple or None when the text is not PEP 440.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    m = PEP440.match(text.strip())
    if not m:
        return None
    release = tuple(int(x) for x in m.group("release").split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    return (int(m.group("epoch") or 0), release, *_pep440_suffix(m))


def _pep440_suffix(m: re.Match) -> Tuple[Tuple, Tuple, Tuple]:
    """WHAT:       the (pre, post, dev) parts of a matched PEP 440 version in sortable form.
    WHY:          PEP 440 order: 1.0.dev0 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1; split out of _pep440 (rule C7).
    RUNS WHEN:    _pep440().
    PARAMS:       m: PEP440 match.
    RETURNS:      (pre, post, dev) tuples.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    post = m.group("post_n1") or m.group("post_n2")
    has_post, has_dev = post is not None or m.group("post_l") is not None, m.group("dev_n") is not None
    if m.group("pre_l"):
        pre = (PRE_RANK[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
    else:
        pre = (DEV_ONLY_RANK, 0) if has_dev and not has_post else (FINAL_RANK, 0)
    return pre, _post_part(has_post, post), _dev_part(m.group("dev_n"))


def _post_part(has_post: bool, number: Optional[str]) -> Tuple:
    """WHAT:       the sortable post-release part: (n,) for .postN, LOWEST when there is none.
    WHY:          1.0 < 1.0.post0 < 1.0.post1; split out of _pep440_suffix (rule C7).
    RUNS WHEN:    _pep440_suffix().
    PARAMS:       has_post: the version has a post-release; number: its number ("" or None means 0).
    RETURNS:      tuple.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return (int(number or 0),) if has_post else LOWEST


def _dev_part(number: Optional[str]) -> Tuple:
    """WHAT:       the sortable dev-release part: (0, n) for .devN, (1, 0) when there is none (after any dev).
    WHY:          1.0.dev1 < 1.0; split out of _pep440_suffix (rule C7).
    RUNS WHEN:    _pep440_suffix().
    PARAMS:       number: the dev number text, "" for ".dev", None when there is no dev part.
    RETURNS:      tuple.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return (0, int(number or 0)) if number is not None else (1, 0)


def _semver(text: str) -> Optional[Tuple]:
    """WHAT:       a sortable form of a SemVer 2.0 version (pre-release before release, identifiers compared
                  numerically when numeric), or None.
    WHY:          npm versions are SemVer: 1.3.0-beta.1 < 1.3.0.
    RUNS WHEN:    _order().
    PARAMS:       text: version.
    RETURNS:      tuple or None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    m = SEMVER.match(text.strip())
    if not m:
        return None
    core = tuple(int(x) for x in m.group("core").split("."))
    if m.group("pre") is None:
        return core, (1,)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group("pre").split("."))
    return core, (0, ids)


def _order(eco: str, version: str) -> Optional[Tuple]:
    """WHAT:       the sortable form of version for its ecosystem; "0" is the lowest of all (OSV "introduced").
    WHY:          OSV ranges are compared in the ecosystem's own order.
    RUNS WHEN:    _range_hits().
    PARAMS:       eco: ecosystem; version: version text.
    RETURNS:      tuple or None when it cannot be read.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if version.strip() == "0":
        return (BOTTOM,)
    parsed = _pep440(version) if eco == PYPI else _semver(version)
    return (RANKED, parsed) if parsed is not None else None


def _range_hits(eco: str, version: str, events: List[Dict[str, str]]) -> Optional[bool]:
    """WHAT:       True / False when version is / is not inside the OSV range events; None when a version cannot be
                  ordered.
    WHY:          spec STD-002 G11a-03: a range may open and close several times (introduced, fixed, introduced…);
                  last_affected is inclusive, fixed is not.
    RUNS WHEN:    _vuln_findings().
    PARAMS:       eco: ecosystem; version: the locked version; events: OSV range events.
    RETURNS:      bool or None.
    CAUTION:      "limit" events (git ranges) are ignored here; git ranges are counted as not comparable earlier.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    here = _order(eco, version)
    marks = [(kind, _order(eco, str(v))) for e in events for kind, v in e.items()
             if kind in ("introduced", "fixed", "last_affected")]
    if here is None or any(o is None for _, o in marks):
        return None
    return _walk(here, sorted(marks, key=lambda km: km[1]))


def _walk(here: Tuple, marks: List[Tuple[str, Tuple]]) -> bool:
    """WHAT:       walk the sorted range events up to the version: introduced opens, fixed (at or below) and
                  last_affected (below) close; the state after the last event at or below the version is the answer.
    WHY:          split out of _range_hits (rule C7); one rule for any number of intervals.
    RUNS WHEN:    _range_hits().
    PARAMS:       here: sortable version; marks: (event kind, sortable version) sorted by version.
    RETURNS:      True when affected.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    affected = False
    for kind, at in marks:
        if kind == "introduced" and here >= at:
            affected = True
        elif (kind == "fixed" and here >= at) or (kind == "last_affected" and here > at):
            affected = False
    return affected


def _records(data: Any) -> List[Dict[str, Any]]:
    """WHAT:       OSV records from a loaded advisory file: a list of records, one record, {"vulns": [...]}, or
                  osv-scanner output {"results": [{"packages": [{"vulnerabilities": [...]}]}]}.
    WHY:          users bring the database export or the scanner output; both hold the same records.
    RUNS WHEN:    load_advisories().
    PARAMS:       data: parsed JSON.
    RETURNS:      records.
    RAISES:       ValueError for any other shape.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if not isinstance(data, dict):
        raise ValueError("not OSV records nor osv-scanner output")
    if "results" in data:
        return _scanner_records(data["results"] or [])
    if "vulns" in data:
        return list(data["vulns"] or [])
    if "affected" in data:
        return [data]
    raise ValueError("not OSV records nor osv-scanner output")


def _scanner_records(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """WHAT:       the OSV records nested in osv-scanner output (results → packages → vulnerabilities).
    WHY:          the scanner groups full OSV records per package; split out of _records (rule C7).
    RUNS WHEN:    _records().
    PARAMS:       results: the "results" list.
    RETURNS:      records.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return [v for res in results for pk in res.get("packages") or [] for v in pk.get("vulnerabilities") or []]


def _vuln_findings(pkg: Dict[str, Any], records: List[Dict[str, Any]], counts: Dict[str, Any]) -> List[Finding]:
    """WHAT:       DEP-VULN for each OSV record whose affected package (same ecosystem, same normalised name) lists
                  the version or has a range containing it; ranges that cannot be compared are counted.
    WHY:          spec STD-002 G11a-03 / Q44: flaws come only from the records given, never invented.
    RUNS WHEN:    check(), per package, when advisory files were given.
    PARAMS:       pkg: package dict; records: OSV records; counts: result counts (version_not_comparable grows).
    RETURNS:      findings.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    out = []
    for rec in records:
        hit, unknown, fixes = _record_hit(pkg, rec)
        counts["version_not_comparable"] += unknown and not hit
        if hit:
            fix = _first_fix(pkg["eco"], pkg["version"], fixes)
            out.append(_f("DEP-VULN", pkg["file"], pkg["line"], pkg["name"],
                          f"{pkg['name']} {pkg['version']} is affected by {rec.get('id', '?')}; "
                          + (f"fixed in {fix}" if fix else "no fixed version listed")))
    return out


def _record_hit(pkg: Dict[str, Any], rec: Dict[str, Any]) -> Tuple[bool, bool, List[str]]:
    """WHAT:       (affected, a range could not be compared, fixed versions) of one OSV record for one package.
    WHY:          an explicit "versions" list or any range that contains the version is enough; git ranges and
                  unreadable versions are "not comparable", never "not affected"; split out of _vuln_findings (C7).
    RUNS WHEN:    _vuln_findings(), per record.
    PARAMS:       pkg: package dict; rec: OSV record.
    RETURNS:      (hit, unknown, fixes).
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    hit, unknown, fixes = False, False, []
    for aff in _affecting(pkg, rec):
        hit = hit or pkg["version"] in (aff.get("versions") or [])
        for rng in aff.get("ranges") or []:
            res = _one_range(pkg, rng)
            unknown, hit = unknown or res is None, hit or bool(res)
            fixes += [e["fixed"] for e in rng.get("events") or [] if "fixed" in e]
    return hit, unknown, fixes


def _one_range(pkg: Dict[str, Any], rng: Dict[str, Any]) -> Optional[bool]:
    """WHAT:       whether one OSV range contains the package version; None when it cannot be compared.
    WHY:          a GIT range names commits, not release versions, so it is "not comparable", never "not
                  affected"; split out of _record_hit (rule C7).
    RUNS WHEN:    _record_hit(), per range.
    PARAMS:       pkg: package dict (eco, version); rng: one OSV range.
    RETURNS:      True / False / None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if rng.get("type") == "GIT":
        return None
    return _range_hits(pkg["eco"], pkg["version"], rng.get("events") or [])


def _affecting(pkg: Dict[str, Any], rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """WHAT:       the "affected" entries of an OSV record for this package: same ecosystem, same normalised name.
    WHY:          the same name in two ecosystems is two packages; split out of _vuln_findings (rule C7).
    RUNS WHEN:    _vuln_findings(), per record.
    PARAMS:       pkg: package dict; rec: OSV record.
    RETURNS:      matching affected entries.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    name = _name(pkg["eco"], pkg["name"])
    return [aff for aff in rec.get("affected") or []
            if (aff.get("package") or {}).get("ecosystem") == pkg["eco"]
            and _name(pkg["eco"], str((aff.get("package") or {}).get("name", ""))) == name]


def _first_fix(eco: str, version: str, fixes: List[str]) -> Optional[str]:
    """WHAT:       the lowest fixed version above the locked one, or None.
    WHY:          the finding tells what to upgrade to, from the record itself.
    RUNS WHEN:    _vuln_findings().
    PARAMS:       eco: ecosystem; version: locked version; fixes: fixed versions of the record.
    RETURNS:      version or None.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    here = _order(eco, version)
    above = [(_order(eco, f), f) for f in fixes if _order(eco, f) is not None]
    above = [x for x in above if here is None or x[0] > here]
    return min(above)[1] if above else None


# --- inputs ------------------------------------------------------------------------------------------------------

def _json(path: Path) -> Any:
    """WHAT:       parsed JSON of path.
    WHY:          every input file fails the same way: ValueError → exit 2.
    RUNS WHEN:    input loaders.
    PARAMS:       path: file.
    RETURNS:      parsed value.
    RAISES:       ValueError when unreadable or not JSON.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"{path}: {e}") from e


def load_sbom(path: Optional[Path]) -> Dict[Tuple[str, str], str]:
    """WHAT:       {(normalised name, version), (name, ""): licence expression} from a CycloneDX SBOM.
    WHY:          Q55: an SBOM produced by the project's build tool states each licence.
    RUNS WHEN:    check().
    PARAMS:       path: SBOM file or None.
    RETURNS:      licence index (empty without a file).
    RAISES:       ValueError when the file is not a CycloneDX JSON object.
    CAUTION:      the name-only entry lets another version of the package take this licence.
    TEST:         tests/test_deps_check.py::test_good_project_passes_and_counts
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if path is None:
        return {}
    data = _json(path)
    if not isinstance(data, dict) or not isinstance(data.get("components", []), list):
        raise ValueError(f"{path}: not a CycloneDX SBOM")
    out: Dict[Tuple[str, str], str] = {}
    for c in data.get("components", []):
        lic = _sbom_licence(c)
        eco = NPM if str(c.get("purl", "")).startswith("pkg:npm/") else PYPI
        if lic and c.get("name"):
            out[(_name(eco, c["name"]), str(c.get("version", "")))] = lic
            out.setdefault((_name(eco, c["name"]), ""), lic)
    return out


def _sbom_licence(component: Dict[str, Any]) -> str:
    """WHAT:       the licence expression of one CycloneDX component ("expression", else license id, else name; several
                  entries joined with AND), or "".
    WHY:          CycloneDX allows each form; several listed licences all apply; split out of load_sbom (rule C7).
    RUNS WHEN:    load_sbom(), per component.
    PARAMS:       component: CycloneDX component.
    RETURNS:      expression or "".
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    parts = []
    for x in component.get("licenses") or []:
        lic = x.get("license") or {}
        parts.append(x.get("expression") or lic.get("id") or lic.get("name") or "")
    return " AND ".join(p for p in parts if p)


def load_policy(path: Optional[Path], root: Path) -> Dict[str, Any]:
    """WHAT:       the licence policy {"allow": [SPDX], "waivers": {package: "who, YYYY-MM-DD — why"}}.
    WHY:          Q54: the project decides which copyleft licences it accepts and signs exceptions.
    RUNS WHEN:    main().
    PARAMS:       path: --policy or None for the default file (absent default = empty policy); root: repo root.
    RETURNS:      policy dict.
    RAISES:       ValueError when the file is missing (explicit path), not JSON, or has the wrong shape.
    TEST:         tests/test_deps_check.py::test_nothing_to_check_or_broken_input_exits_2
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    p = path if path is not None else root / DEFAULT_POLICY
    if path is None and not p.is_file():
        return {}
    data = _json(p)
    ok = (isinstance(data, dict) and isinstance(data.get("allow", []), list)
          and isinstance(data.get("waivers", {}), dict))
    if not ok:
        raise ValueError(f"{p}: expected {{'allow': [SPDX], 'waivers': {{package: text}}}}")
    return data


def load_advisories(paths: Optional[List[Path]]) -> Optional[List[Dict[str, Any]]]:
    """WHAT:       every OSV record of the given files, or None when no file was given.
    WHY:          None means "flaws not checked" (counted), an empty list means "checked, none known".
    RUNS WHEN:    check().
    PARAMS:       paths: advisory files or None.
    RETURNS:      records or None.
    RAISES:       ValueError when a file is unreadable or of another shape.
    TEST:         tests/test_deps_check.py::test_osv_scanner_output_is_read
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    if not paths:
        return None
    out: List[Dict[str, Any]] = []
    for p in paths:
        try:
            out += _records(_json(p))
        except ValueError as e:
            raise ValueError(f"{p}: {e}") from e
    return out


def installed_info(name: str) -> Tuple[Optional[str], Optional[str]]:
    """WHAT:       (licence, version) of an installed distribution: License-Expression, else a short License field,
                  else the first licence classifier; (None, None) when it is not installed.
    WHY:          Q55: the third licence source, only with --installed.
    RUNS WHEN:    check() with --installed.
    PARAMS:       name: distribution name.
    RETURNS:      (licence text or None, version or None).
    CAUTION:      the answer depends on the environment the check runs in; tests inject a reader instead, so this
                  function itself runs only on a real --installed run.
    TEST:         tests/test_deps_check.py::test_installed_metadata_is_a_licence_source (reader injected)
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    try:
        md = metadata.metadata(name)
    except metadata.PackageNotFoundError:
        return None, None
    short = md.get("License") if md.get("License") and "\n" not in md.get("License") else None
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or [] if c.startswith("License ::")]
    return md.get("License-Expression") or short or (classifiers[0] if classifiers else None), md.get("Version")


# --- check / SBOM / CLI ------------------------------------------------------------------------------------------

def _purl(pkg: Dict[str, Any]) -> str:
    """WHAT:       the package URL of a package (pkg:pypi/name@v, pkg:npm/%40scope/name@v).
    WHY:          other tools join SBOM entries by purl.
    RUNS WHEN:    sbom().
    PARAMS:       pkg: package dict.
    RETURNS:      purl text.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    kind = "npm" if pkg["eco"] == NPM else "pypi"
    return f"pkg:{kind}/{_name(pkg['eco'], pkg['name']).replace('@', '%40')}@{pkg['version']}"


def sbom(packages: List[Dict[str, Any]]) -> Dict[str, Any]:
    """WHAT:       a CycloneDX 1.5 document listing the packages, with licence expressions when known.
    WHY:          spec STD-002 G11a-04: the inventory can be handed to other scanners.
    RUNS WHEN:    main() with --sbom-out.
    PARAMS:       packages: package dicts after check().
    RETURNS:      SBOM dict.
    TEST:         tests/test_deps_check.py::test_sbom_out_writes_cyclonedx
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    comps = []
    for p in packages:
        c = {"type": "library", "name": p["name"], "version": p["version"], "purl": _purl(p)}
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        comps.append(c)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps}


def _context(index: Dict[Tuple[str, str], str], info: Optional[Info], policy: Dict[str, Any],
             today: Optional[dt.date]) -> Dict[str, Any]:
    """WHAT:       the licence context shared by every package: SBOM index, installed reader, policy, allow set, the
                  day, and the licence-source counters.
    WHY:          split out of check (rule C7); one place builds what _licence_findings reads.
    RUNS WHEN:    check().
    PARAMS:       index: load_sbom() result; info: installed metadata reader or None; policy: licence policy;
                  today: the day of the check, or None for today.
    RETURNS:      context dict.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    return {"sbom": index, "info": info, "policy": policy, "allow": {_spdx(a) for a in policy.get("allow", [])},
            "today": today or dt.date.today(), "sources": dict.fromkeys(("sbom", "lock", "installed", "none"), 0)}


def check(root: Path, advisories: Optional[List[Path]] = None, sbom: Optional[Path] = None, installed: bool = False,
          policy: Optional[Dict[str, Any]] = None, today: Optional[dt.date] = None,
          info: Optional[Info] = None) -> Dict[str, Any]:
    """WHAT:       DEP-PIN, DEP-LOCK, DEP-LICENSE and DEP-VULN over every project folder of a repository.
    WHY:          one call for the CLI, the skill and the tests.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: repository root; advisories: OSV / osv-scanner files or None; sbom: CycloneDX file or None;
                  installed: read installed metadata as a licence source; policy: licence policy (see
                  load_policy); today: the day of the check (tests fix it); info: installed metadata reader
                  (default installed_info).
    RETURNS:      {"verdict": PASS | BLOCK | NOT_RUN, "findings", "packages" (count), "inventory", "counts"}.
    RAISES:       ValueError when a manifest or an input file is unreadable.
    CAUTION:      vuln_not_checked = packages with no known version (DEP-PIN / DEP-LOCK, never compared) + every
                  versioned package when no advisory file was given. _pin_and_lock must stay one finding per package.
    TEST:         tests/test_deps_check.py::test_good_project_passes_and_counts,
                  tests/test_deps_check.py::test_unpinned_or_unlocked_packages_count_as_flaws_not_checked
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new; unpinned packages counted as not checked"""
    records = load_advisories(advisories)
    ctx = _context(load_sbom(sbom), (info or installed_info) if installed else None, policy or {}, today)
    counts: Dict[str, Any] = {"license_source": ctx["sources"], "version_not_comparable": 0, "vuln_not_checked": 0}
    projects = _projects(root)
    findings: List[Finding] = []
    inventory: List[Dict[str, Any]] = []
    for _, proj in sorted(projects.items()):
        found, packages = _pin_and_lock(proj)
        findings += found
        counts["vuln_not_checked"] += len(found)  # one DEP-PIN / DEP-LOCK per package whose version is unknown
        for pkg in packages:
            findings += _licence_findings(pkg, ctx)
            findings += _vuln_findings(pkg, records, counts) if records is not None else []
        inventory += packages
    counts["vuln_not_checked"] += len(inventory) if records is None else 0
    verdict = "NOT_RUN" if not projects else "BLOCK" if findings else "PASS"
    return {"verdict": verdict, "findings": findings, "packages": len(inventory), "inventory": inventory,
            "counts": counts}


def _summary(r: Dict[str, Any]) -> str:
    """WHAT:       the last line of the text report: verdict, packages and every "not checked" count.
    WHY:          a PASS must show what it did not check.
    RUNS WHEN:    main().
    PARAMS:       r: check() result.
    RETURNS:      one line.
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    src, c = r["counts"]["license_source"], r["counts"]
    return (f"{r['verdict']} | packages {r['packages']} | licence source: sbom {src['sbom']}, lock {src['lock']}, "
            f"installed {src['installed']}, none {src['none']} | not comparable {c['version_not_comparable']} | "
            f"flaws not checked {c['vuln_not_checked']}")


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check the repository's dependencies, print the report, optionally write an SBOM.
    WHY:          the developer runs it when a manifest changes; CI runs it on every such change.
    RUNS WHEN:    `python tk_deps_check.py [--root .] [--advisories F ...] [--sbom F] [--installed] [--policy F]
                  [--sbom-out F] [--json]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 no manifest or an unreadable input.
    AFFECTS:      stdout / stderr; writes the --sbom-out file.
    TEST:         tests/test_deps_check.py::test_nothing_to_check_or_broken_input_exits_2
    CHANGED:      2026-12-09 · LilCheesy · dependency check · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen dependency gate (offline)")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--advisories", type=Path, nargs="*", help="OSV records or osv-scanner JSON output")
    ap.add_argument("--sbom", type=Path, help="CycloneDX JSON stating licences")
    ap.add_argument("--installed", action="store_true", help="also read licences of installed packages")
    ap.add_argument("--policy", type=Path, help=f"licence policy (default {DEFAULT_POLICY})")
    ap.add_argument("--sbom-out", type=Path, help="write a CycloneDX 1.5 SBOM here")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.root, a.advisories, a.sbom, a.installed, load_policy(a.policy, a.root))
    except ValueError as e:
        print(f"NOT RUN: {e}", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.sbom_out:
        a.sbom_out.write_text(json.dumps(sbom(r["inventory"]), indent=1) + "\n", encoding="utf-8")
    if r["verdict"] == "NOT_RUN":
        print("NOT RUN: no requirements*.txt, pyproject.toml, package.json or lockfile found", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.json:
        print(json.dumps({k: v for k, v in r.items() if k != "inventory"}, indent=1))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}:{f['line'] or '-'} {f['package']}: {f['why']}")
        print(_summary(r))
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
