"""Phase 3b rules for names, encoding, tests and dependencies: N1, N4, T1, T4, O2, O3.

WHAT:       N1 — new Python names follow PEP 8 (pep8-naming N801 / N802 / N803 / N806 / N816, pycodestyle E741).
            N4 — changed text files are valid UTF-8 (no BOM in code) with one line ending, matching .gitattributes.
            T1 — a changed public function is reached by a test changed in the same change (SUSPECT).
            T4 — tests are hermetic: no sleep over the limit, no real network, no wall clock.
            O2 — new dependencies are pinned, the lock file changes with them, and the licence is allowed (SPDX).
            O3 — new environment variables and published ports are documented in a README or .env.example.
WHY:        Code standard spec N1, N4, T1, T4, O2, O3 + A3b, A12 step 4 (phase 3b). Owner 01/12/2026: "theo chuẩn
            quốc tế vs open source" — every rule names the public standard it enforces in `standard`.
RUNS WHEN:  engine.review(): N1 / T4 per changed Python file (added lines only); N4, T1, O2, O3 once per change.
AFFECTS:    Reads changed files and docs under ctx.root. Writes nothing.
CAUTION:    T1 reaches a function by its name appearing in a changed test file (reverse call graph by name), so it is
            SUSPECT and never blocks alone. O2 knows licences only from config `known_licenses` (offline by design):
            an unknown licence is SUSPECT and asks a person. N1 follows PEP 8, which is looser than spec draft N1
            (single-letter names are allowed except l / O / I; no bool prefix) — recorded in spec A13.
CHANGED:    2026-12-03 · LilCheesy · code standard phase 3b · new
"""
from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path, PurePosixPath
from typing import Iterator, List, Optional, Set, Tuple

from . import pysource as ps
from .core import BLOCK, SURE, SUSPECT, WARN, ChangedFile, Context, Evidence, Finding, RuleBase
from .diff_model import FileDiff
from .rules_code import _added_nodes, _src
from .rules_data import _files, _read
from .rules_text import ChangeRule

CAP_WORDS = re.compile(r"^_*[A-Z][A-Za-z0-9]*$")
LOWER = re.compile(r"^_*[a-z][a-z0-9_]*$|^__[a-z][a-z0-9_]*__$|^_+$")  # `_` / `__` = throwaway (backtest 03/12)
UPPER = re.compile(r"^_*[A-Z][A-Z0-9_]*$")
AMBIGUOUS = ("l", "O", "I")  # PEP 8 "Names to Avoid" / pycodestyle E741
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*([^#]*)")
PYPROJECT_DEP = re.compile(r"^\s*[\"']([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*([<>=!~][^\"';]*)?[^\"']*[\"']\s*,?\s*$")
NPM_DEP = re.compile(r"^\s*\"(@?[\w./-]+)\"\s*:\s*\"([^\"]*)\"\s*,?\s*$")
NPM_BLOCK = re.compile(r"\"(\w*[dD]ependencies)\"\s*:\s*\{")
EXACT_PIP = re.compile(r"^===?\s*[\w.!+-]+\s*(;.*)?$")
EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+([-+][\w.-]+)?$")
ENV_READ = re.compile(r"(?:getenv|environ\.get)\(\s*[\"']([A-Z][A-Z0-9_]*)[\"']|environ\[\s*[\"']([A-Z][A-Z0-9_]*)[\"']\s*\]")
COMPOSE_ENV = re.compile(r"^\s*-\s*[\"']?([A-Z][A-Z0-9_]*)=|^\s+([A-Z][A-Z0-9_]*):\s")
COMPOSE_PORT = re.compile(r"^\s*-\s*[\"']?(?:[\d.]+:)?(\d+):\d+")


# ---------------------------------------------------------------- N1 PEP 8 names

class Pep8Names(RuleBase):
    """WHAT:       N1 (see module docstring).
    WHY:          spec N1: one naming convention per language lets a reader tell a class from a constant at a glance.
    RUNS WHEN:    engine.review(), per Python file.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "N1"
    group = "N"
    severity = WARN
    certainty = SURE
    algorithm = "AST name classes (class / def / argument / local / module) against the PEP 8 regexes"
    standard = "PEP 8 Naming Conventions (pep8-naming N801, N802, N803, N806, N816; pycodestyle E741)"
    title = "new names follow PEP 8"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and f.tree is not None

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        ignore = ctx.config["naming_ignore"]
        seen: Set[Tuple[int, str]] = set()
        out: List[Finding] = []
        for line, name, code, why in _naming_facts(f.tree):
            if line in f.added and (line, name) not in seen and not any(fnmatch.fnmatch(name, g) for g in ignore):
                seen.add((line, name))
                out.append(self.make(f.path, line, [Evidence(1, f.path, line, _src(f, line), "DECL")],
                                     f"PEP 8 {code}: `{name}` {why}.", "Rename it in the PEP 8 style (classes "
                                     "CapWords, functions / variables snake_case, constants UPPER_CASE)."))
        return out


def _naming_facts(tree: ast.AST) -> Iterator[Tuple[int, str, str, str]]:
    """WHAT:       (line, name, pep8 code, reason) for every name in the tree that breaks a PEP 8 naming rule.
    WHY:          spec A3b N1 — one pass, each name class with its own regex.
    RUNS WHEN:    Pep8Names.detect().
    PARAMS:       tree: module AST.
    RETURNS:      iterator of facts (all lines; the caller keeps the added ones).
    TEST:         tests/test_review_rules_phase3b.py::test_n1_pep8_names_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    for n in ast.walk(tree):
        if isinstance(n, ast.ClassDef) and not CAP_WORDS.match(n.name):
            yield n.lineno, n.name, "N801", "is a class name that is not CapWords"
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from _function_facts(n)
    for st in getattr(tree, "body", []):
        for name, line in _stored(st):
            if not (LOWER.match(name) or UPPER.match(name)):
                yield line, name, "N816", "is a mixedCase module name (use snake_case or UPPER_CASE)"
            elif name in AMBIGUOUS:
                yield line, name, "E741", "is an ambiguous name (l / O / I look like 1 and 0)"


def _function_facts(fn: ast.AST) -> Iterator[Tuple[int, str, str, str]]:
    """WHAT:       naming facts of one function: its name, its arguments and the locals it assigns.
    WHY:          keeps _naming_facts() under the complexity limit (spec C7).
    RUNS WHEN:    _naming_facts(), per function.
    PARAMS:       fn: FunctionDef / AsyncFunctionDef.
    RETURNS:      iterator of (line, name, code, reason).
    TEST:         tests/test_review_rules_phase3b.py::test_n1_pep8_names_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    if not LOWER.match(fn.name):
        yield fn.lineno, fn.name, "N802", "is a function name that is not lowercase"
    for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs:
        if not LOWER.match(a.arg) and a.arg not in AMBIGUOUS:
            yield a.lineno, a.arg, "N803", "is an argument name that is not lowercase"
    yield from _local_facts(fn)


def _local_facts(fn: ast.AST) -> Iterator[Tuple[int, str, str, str]]:
    """WHAT:       naming facts of the names a function body assigns (nested defs / classes judged on their own).
    WHY:          PEP 8 N806 / E741 for locals; split from _function_facts for the complexity limit (spec C7).
    RUNS WHEN:    _function_facts().
    PARAMS:       fn: function node.
    RETURNS:      iterator of (line, name, code, reason).
    TEST:         tests/test_review_rules_phase3b.py::test_n1_pep8_names_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    nodes = (n for st in fn.body for n in ast.walk(st) if not isinstance(n, (ast.FunctionDef, ast.ClassDef)))
    for name, line in (pair for n in nodes for pair in _stored(n)):
        if name in AMBIGUOUS:
            yield line, name, "E741", "is an ambiguous name (l / O / I look like 1 and 0)"
        elif not LOWER.match(name):
            yield line, name, "N806", "is a variable in a function that is not lowercase"


def _stored(n: ast.AST) -> List[Tuple[str, int]]:
    """WHAT:       (name, line) of plain names an assignment statement stores into.
    WHY:          only assignment targets are new names; loop / comprehension targets follow the same regex via here.
    RUNS WHEN:    _naming_facts(), _function_facts().
    PARAMS:       n: any node.
    RETURNS:      list of (name, line); empty for non-assignments.
    TEST:         tests/test_review_rules_phase3b.py::test_n1_quiet_on_pep8_names
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, (ast.AnnAssign, ast.AugAssign)) \
        else []
    return [(t.id, t.lineno) for tg in targets for t in ast.walk(tg) if isinstance(t, ast.Name)]


# ---------------------------------------------------------------- N4 encoding and line endings

class TextEncoding(ChangeRule):
    """WHAT:       N4 (see module docstring).
    WHY:          spec N4 ("CRLF changed a vendored file's hash", 26/11/2026): bytes that differ by platform break
                  hashes, diffs and parsers.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "N4"
    group = "N"
    severity = WARN
    certainty = SURE
    algorithm = "strict UTF-8 decode; BOM check; CRLF / LF counts against the last matching .gitattributes eol"
    standard = "RFC 3629 (UTF-8), PEP 3120 (UTF-8 source), gitattributes(5) eol"
    title = "text files are UTF-8 with one line ending"

    def detect_change(self, ctx: Context) -> List[Finding]:
        attrs = _eol_rules(_read(ctx, ".gitattributes"))
        out: List[Finding] = []
        for d in ctx.diff_files:
            data = _bytes(ctx, d)
            problem = _encoding_problem(d.path, data, ctx) if data is not None else None
            problem = problem or (_eol_problem(d.path, data, attrs) if data is not None else None)
            if problem:
                out.append(self.make(d.path, problem[0], [Evidence(1, d.path, problem[0], problem[1], "DECL")],
                                     problem[1], "Save the file as UTF-8 without BOM, with the line ending set in "
                                     ".gitattributes (LF when none is set), e.g. `git add --renormalize .`."))
        return out


def _bytes(ctx: Context, d: FileDiff) -> Optional[bytes]:
    """WHAT:       raw bytes of a changed text file, or None (deleted, excluded, missing, binary).
    WHY:          N4 must see the bytes git stores, not text decoded with replacement characters.
    RUNS WHEN:    TextEncoding.detect_change(), per file.
    PARAMS:       ctx: run context; d: file diff.
    RETURNS:      bytes or None.
    TEST:         tests/test_review_rules_phase3b.py::test_n4_bad_encoding_bom_and_mixed_endings
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    p = Path(ctx.root) / d.path
    if d.status in ("deleted", "binary") or _excluded(d.path, ctx) or not p.is_file():
        return None
    data = p.read_bytes()
    return None if b"\x00" in data else data


def _excluded(path: str, ctx: Context) -> bool:
    """WHAT:       True when the path matches a config `exclude` glob (vendor, generated).
    WHY:          spec EC-01 — vendored and generated files are not judged.
    RUNS WHEN:    change rules here.
    PARAMS:       path: repo-relative path; ctx: run context.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3b.py::test_f3_quiet_in_tests_docs_and_python
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    return any(fnmatch.fnmatch(path, g) for g in ctx.config["exclude"])


def _encoding_problem(path: str, data: bytes, ctx: Context) -> Optional[Tuple[int, str]]:
    """WHAT:       (line, reason) when the bytes are not UTF-8 or a code file starts with a BOM, else None.
    WHY:          RFC 3629 / PEP 3120; a BOM breaks shebangs and some parsers.
    RUNS WHEN:    TextEncoding.detect_change().
    PARAMS:       path: file path; data: raw bytes; ctx: run context (bom_suffixes).
    RETURNS:      (line, reason) or None.
    TEST:         tests/test_review_rules_phase3b.py::test_n4_bad_encoding_bom_and_mixed_endings
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new · the bad byte is found without reading the exception (spec S8)"""
    bad = _first_bad_byte(data)
    if bad is not None:
        return data[:bad].count(b"\n") + 1, f"`{path}` is not valid UTF-8 (byte {bad}): tools that read UTF-8 show " \
            "garbage or fail."
    if data.startswith(b"\xef\xbb\xbf") and PurePosixPath(path).suffix.lower() in ctx.config["bom_suffixes"]:
        return 1, f"`{path}` starts with a UTF-8 BOM: shebang lines and some parsers break on it."
    return None


def _first_bad_byte(data: bytes) -> Optional[int]:
    """WHAT:       offset of the first byte that is not valid UTF-8, or None.
    WHY:          the position comes from the bytes, not from an exception text (spec S8: no exception text in output).
    RUNS WHEN:    _encoding_problem().
    PARAMS:       data: raw bytes.
    RETURNS:      offset or None.
    TEST:         tests/test_review_rules_phase3b.py::test_n4_bad_encoding_bom_and_mixed_endings
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    good = data.decode("utf-8", errors="ignore").encode("utf-8")
    if good == data:
        return None
    return next((i for i, (x, y) in enumerate(zip(data, good)) if x != y), len(good))


def _eol_rules(text: str) -> List[Tuple[str, str]]:
    """WHAT:       (pattern, "lf" | "crlf") for every .gitattributes line that sets eol.
    WHY:          the repo's own declared line ending is the reference (gitattributes(5)).
    RUNS WHEN:    TextEncoding.detect_change(), once.
    PARAMS:       text: .gitattributes text ("" = none).
    RETURNS:      rules in file order (the last match wins).
    TEST:         tests/test_review_rules_phase3b.py::test_n4_gitattributes_eol_lf_flags_crlf_file
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    out = []
    for ln in text.splitlines():
        m = re.search(r"\beol=(lf|crlf)\b", ln)
        if m and ln.strip() and not ln.lstrip().startswith("#"):
            out.append((ln.split()[0], m.group(1)))
    return out


def _eol_problem(path: str, data: bytes, rules: List[Tuple[str, str]]) -> Optional[Tuple[int, str]]:
    """WHAT:       (line, reason) when line endings are mixed, or differ from the .gitattributes eol, else None.
    WHY:          spec A3b N4 — count CRLF and bare LF.
    RUNS WHEN:    TextEncoding.detect_change().
    PARAMS:       path: file path; data: raw bytes; rules: parsed eol rules.
    RETURNS:      (line, reason) or None.
    TEST:         tests/test_review_rules_phase3b.py::test_n4_quiet_on_clean_utf8_lf
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    lines = data.split(b"\n")[:-1]
    crlf = [i + 1 for i, ln in enumerate(lines) if ln.endswith(b"\r")]
    bare = [i + 1 for i, ln in enumerate(lines) if not ln.endswith(b"\r")]
    want = _wanted_eol(path, rules)
    if crlf and bare and want is None:
        return crlf[0], f"`{path}` mixes CRLF and LF line endings: every line can show as changed in a diff."
    wrong = {"lf": crlf, "crlf": bare}.get(want or "", [])
    if not wrong:
        return None
    return wrong[0], f"`{path}` has {'CRLF' if want == 'lf' else 'LF'} line endings but .gitattributes sets " \
        f"eol={want}: hashes and diffs differ between machines."


def _wanted_eol(path: str, rules: List[Tuple[str, str]]) -> Optional[str]:
    """WHAT:       the eol of the last .gitattributes rule matching the path (or its file name), else None.
    WHY:          gitattributes(5): the last matching line wins.
    RUNS WHEN:    _eol_problem().
    PARAMS:       path: repo-relative path; rules: parsed (pattern, eol) rules.
    RETURNS:      "lf" / "crlf" / None.
    TEST:         tests/test_review_rules_phase3b.py::test_n4_gitattributes_eol_lf_flags_crlf_file
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    name = PurePosixPath(path).name
    return next((eol for pat, eol in reversed(rules) if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(name, pat)), None)


# ---------------------------------------------------------------- T1 changed public function reached by a test

class TestReachesChange(ChangeRule):
    """WHAT:       T1 (see module docstring).
    WHY:          spec T1: a behaviour change no test touches is unproven; a green suite then says nothing about it.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "T1"
    group = "T"
    severity = BLOCK
    certainty = SUSPECT
    algorithm = "changed public defs (AST span ∩ added lines) vs names referenced in the change's test files"
    standard = "ISO/IEC/IEEE 29119-4 (test design: each change has a test that exercises it)"
    title = "a changed public function has a test in the same change"

    def detect_change(self, ctx: Context) -> List[Finding]:
        tests = _test_texts(ctx)
        out: List[Finding] = []
        for d in ctx.diff_files:
            if d.status != "modified" or _is_test(d.path) or not d.path.endswith(".py") or _excluded(d.path, ctx):
                continue  # spec T1 "đổi hành vi": a function that existed before, in a file that existed before
            for name, line in _changed_public(_read(ctx, d.path), d):
                if not re.search(rf"\b{re.escape(name)}\b", tests):
                    out.append(self.make(d.path, line, [Evidence(1, d.path, line, f"def {name}(...)", "SOURCE"),
                                                        Evidence(2, d.path, 0, "no changed test names it", "MISSING")],
                                         f"Public function `{name}` changed but no test in this change refers to it: "
                                         "the new behaviour is unproven.",
                                         f"Add or update a test that calls `{name}` and fails on the old code."))
        return out


def _test_texts(ctx: Context) -> str:
    """WHAT:       text of the test files T1 may count: tests changed in this change, plus tests under the configured
                  private_test_paths (kept off a public repo, so they never appear in a diff).
    WHY:          spec T1 + config private_test_paths (same treatment as DOC-TEST): a repo whose tests are private must
                  not get a T1 finding for every change.
    RUNS WHEN:    TestReachesChange.detect_change(), once.
    PARAMS:       ctx: run context.
    RETURNS:      the joined text.
    CAUTION:      Private tests count even when this change did not touch them (weaker than "a test in the change"); the
                  finding stays SUSPECT either way.
    TEST:         tests/test_review_rules_phase3b.py::test_t1_quiet_when_a_test_in_the_change_reaches_it
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    changed = [_read(ctx, d.path) for d in ctx.diff_files if _is_test(d.path) and d.status != "deleted"]
    globs = [x if any(c in x for c in "*?[") else x.rstrip("/") + "/**/*.py"  # entries are path prefixes
             for x in ctx.config.get("private_test_paths") or []]
    private = [_read(ctx, p) for p in _files(ctx, globs)]
    return " ".join(changed + private)


def _is_test(path: str) -> bool:
    """WHAT:       True for test files (same test as ChangedFile.is_test, plus *.test.js / *.spec.js).
    WHY:          T1 / F rules must agree with the engine on what a test is.
    RUNS WHEN:    change rules here and in rules_front.
    PARAMS:       path: repo-relative path.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3b.py::test_t1_quiet_when_a_test_in_the_change_reaches_it
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    name = PurePosixPath(path).name
    return ChangedFile(path, "modified", {}, []).is_test or ".test." in name or ".spec." in name


def _changed_public(text: str, d: FileDiff) -> List[Tuple[str, int]]:
    """WHAT:       (name, def line) of public functions / methods whose span holds an added line.
    WHY:          spec A3b T1 — "changed function" = added line inside its AST span.
    RUNS WHEN:    TestReachesChange.detect_change(), per Python file.
    PARAMS:       text: new file text; d: its diff.
    RETURNS:      list (empty when the file does not parse).
    TEST:         tests/test_review_rules_phase3b.py::test_t1_public_function_changed_without_test_is_suspect_block
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    try:
        tree = ast.parse(text)
    except SyntaxError:  # E-PARSE reports it; nothing to judge here
        return []
    # module-level functions and methods of module-level classes only: nested helpers are not public API (spec EC-07)
    tops = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    fns = tops + [m for c in tree.body if isinstance(c, ast.ClassDef) for m in c.body
                  if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return [(n.name, n.lineno) for n in fns if not n.name.startswith("_") and n.lineno not in d.added
            and any(n.lineno <= ln <= (n.end_lineno or n.lineno) for ln in d.added)]  # def line added = new function


# ---------------------------------------------------------------- T4 hermetic tests

class HermeticTest(RuleBase):
    """WHAT:       T4 (see module docstring).
    WHY:          spec T4: a test that sleeps, calls the network or reads the clock is slow and fails at random.
    RUNS WHEN:    engine.review(), per test file.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "T4"
    group = "T"
    severity = WARN
    certainty = SURE
    algorithm = "AST calls on added lines: sleep(literal > limit), network calls, wall-clock reads; file-level mock check"
    standard = "ISO/IEC 25010:2023 reliability / testability (repeatable, isolated tests)"
    title = "tests do not sleep, use the network or read the clock"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and f.is_test and f.tree is not None

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        mocked = any(m in (f.text or "") for m in ctx.config["test_mock_markers"])
        out: List[Finding] = []
        for n in _added_nodes(f, (ast.Call,)):
            why = _impure_call(n, ctx, mocked)
            if why:
                out.append(self.make(f.path, n.lineno, [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SINK")],
                                     why, "Mock it (monkeypatch / unittest.mock / freezegun) or pass the value in."))
        return out


def _impure_call(n: ast.Call, ctx: Context, mocked: bool) -> str:
    """WHAT:       the reason a call makes a test non-hermetic, or "".
    WHY:          spec A3b T4 — the three shapes.
    RUNS WHEN:    HermeticTest.detect(), per added call.
    PARAMS:       n: call; ctx: run context; mocked: the file uses a mock marker.
    RETURNS:      reason text or "".
    TEST:         tests/test_review_rules_phase3b.py::test_t4_sleep_network_and_clock_in_tests_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    name = ps.call_name(n)
    reason = _sleep_reason(n, name, ctx)
    if reason or mocked:
        return reason
    root, last = name.split(".")[0], name.split(".")[-1]
    net = ctx.config["network_calls"]
    if last == "urlopen" or (root in net and last in net[root]):
        return f"`{name}` reaches a real server: the test fails offline or when that server changes."
    if any(name.endswith(c) for c in ctx.config["clock_calls"]):
        return f"`{name}` reads the wall clock: the result changes with the day the test runs."
    return ""


def _sleep_reason(n: ast.Call, name: str, ctx: Context) -> str:
    """WHAT:       reason when the call is sleep(<literal number> > test_sleep_max_s), else "".
    WHY:          spec T4 "không sleep cố định > 1 s"; split from _impure_call for the complexity limit (spec C7).
    RUNS WHEN:    _impure_call().
    PARAMS:       n: call; name: its dotted name; ctx: run context.
    RETURNS:      reason or "".
    TEST:         tests/test_review_rules_phase3b.py::test_t4_quiet_on_short_sleep_and_mocked_network
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    arg = n.args[0] if n.args else None
    value = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, (int, float)) else None
    if name.split(".")[-1] == "sleep" and value is not None and value > ctx.config["test_sleep_max_s"]:
        return f"`{name}({value})` makes the suite slow and still races on a slow machine."
    return ""


# ---------------------------------------------------------------- O2 dependencies

class PinnedDependency(ChangeRule):
    """WHAT:       O2 (see module docstring).
    WHY:          spec O2: an unpinned dependency changes under you; a licence outside the allow-list is a legal risk.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "O2"
    group = "O"
    severity = BLOCK
    certainty = SURE
    algorithm = "parse added dependency lines (requirements / pyproject / package.json); exact pin or lock file in the " \
                "change; SPDX licence expression against the allow-list"
    standard = "OpenSSF Scorecard Pinned-Dependencies; SPDX licence identifiers (ISO/IEC 5962:2021)"
    title = "new dependencies are pinned, locked and licence-checked"

    def detect_change(self, ctx: Context) -> List[Finding]:
        changed = {PurePosixPath(d.path).name for d in ctx.diff_files if d.status != "deleted"}
        out: List[Finding] = []
        for d in ctx.diff_files:
            if d.status != "deleted" and not _excluded(d.path, ctx):
                found = (self._finding(d.path, line, name, problems, ctx)
                         for line, name, problems in _dependency_lines(d, ctx, changed))
                out += [f for f in found if f is not None]
        return out

    def _finding(self, path: str, line: int, name: str, problems: List[str], ctx: Context) -> Optional[Finding]:
        """WHAT:       one finding per dependency line: pin / lock problems (SURE) and the licence check.
        WHY:          one line, one finding, all reasons — the person fixes it once.
        RUNS WHEN:    detect_change(), per dependency line.
        PARAMS:       path: file; line: line; name: package; problems: pin / lock reasons; ctx: run context.
        RETURNS:      the finding (certainty SUSPECT only when the licence is unknown and nothing else is wrong), or None
                      when the line is pinned, locked and licence-allowed.
        TEST:         tests/test_review_rules_phase3b.py::test_o2_unpinned_bad_licence_and_unknown
        CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new
                      2026-12-03 · LilCheesy · code standard phase 3b · fix: a clean line gave an empty finding (engine error)"""
        lic = _licence_problem(name, ctx)
        if not problems and not lic:
            return None
        sure = bool(problems) or lic.startswith("licence")
        why = " ".join(problems + [lic]).strip()
        return self.make(path, line, [Evidence(1, path, line, name, "DECL")], why,
                         "Pin an exact version (==x.y.z / \"x.y.z\"), commit the lock file in the same change, and "
                         "record the package's SPDX licence in standard.json known_licenses.",
                         certainty=SURE if sure else SUSPECT)


def _dependency_lines(d: FileDiff, ctx: Context, changed: Set[str]) -> List[Tuple[int, str, List[str]]]:
    """WHAT:       (line, package, pin / lock problems) for every added dependency line of a manifest file.
    WHY:          spec A3b O2 — three manifest kinds, one result shape.
    RUNS WHEN:    PinnedDependency.detect_change(), per file.
    PARAMS:       d: file diff; ctx: run context (lock_files); changed: file names changed in this change.
    RETURNS:      list (empty for non-manifest files).
    TEST:         tests/test_review_rules_phase3b.py::test_o2_quiet_when_pinned_allowed_and_locked
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    name = PurePosixPath(d.path).name
    locked = {kind: bool(set(files) & changed) for kind, files in ctx.config["lock_files"].items()}
    if fnmatch.fnmatch(name, "requirements*.txt"):
        return [(ln, m.group(1), [] if EXACT_PIP.match(m.group(3).strip()) else [_UNPINNED])
                for ln, m in _matches(d, REQ_LINE) if not d.added[ln].lstrip().startswith(("-", "#"))]
    if name == "pyproject.toml":
        return _pyproject_lines(d, locked["python"])
    if name == "package.json":
        return _npm_lines(d, ctx, locked["npm"])
    return []


def _pyproject_lines(d: FileDiff, locked: bool) -> List[Tuple[int, str, List[str]]]:
    """WHAT:       dependency lines of pyproject.toml: pinned with == / === or a Python lock file in the change.
    WHY:          spec O2 — a library may range-pin only when a lock file is committed with it.
    RUNS WHEN:    _dependency_lines().
    PARAMS:       d: file diff; locked: a Python lock file changed in this change.
    RETURNS:      (line, package, problems) list.
    TEST:         tests/test_review_rules_phase3b.py::test_o2_unpinned_bad_licence_and_unknown
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    hint = [_UNPINNED + " (or commit poetry.lock / uv.lock / pdm.lock)"]
    return [(ln, m.group(1), [] if locked or EXACT_PIP.match((m.group(3) or "").strip()) else hint)
            for ln, m in _matches(d, PYPROJECT_DEP)]


def _npm_lines(d: FileDiff, ctx: Context, locked: bool) -> List[Tuple[int, str, List[str]]]:
    """WHAT:       dependency lines of package.json: exact x.y.z version, and the npm lock file in the same change.
    WHY:          spec O2 + OpenSSF Pinned-Dependencies.
    RUNS WHEN:    _dependency_lines().
    PARAMS:       d: file diff; ctx: run context; locked: an npm lock file changed in this change.
    RETURNS:      (line, package, problems) list.
    TEST:         tests/test_review_rules_phase3b.py::test_o2_package_json_needs_lock_file
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    deps = _npm_dep_lines(_read(ctx, d.path))
    lock = [] if locked else ["The lock file (package-lock.json / yarn.lock / pnpm-lock.yaml) is not updated in this "
                              "change, so installs resolve differently."]
    return [(ln, m.group(1), ([] if EXACT_NPM.match(m.group(2)) else [_UNPINNED]) + lock)
            for ln, m in _matches(d, NPM_DEP) if ln in deps]


_UNPINNED = "The version is not pinned exactly: a new release can change the build without any change here."


def _matches(d: FileDiff, pattern: re.Pattern) -> List[Tuple[int, re.Match]]:
    """WHAT:       (line, match) for added lines matching the pattern.
    WHY:          shared by the three manifest parsers.
    RUNS WHEN:    _dependency_lines().
    PARAMS:       d: file diff; pattern: line regex.
    RETURNS:      sorted list.
    TEST:         tests/test_review_rules_phase3b.py::test_o2_unpinned_bad_licence_and_unknown
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    return [(ln, m) for ln, text in sorted(d.added.items()) for m in [pattern.match(text)] if m and text.strip()]


def _npm_dep_lines(text: str) -> Set[int]:
    """WHAT:       line numbers inside a "*dependencies": { … } block of package.json.
    WHY:          "name": "x" lines elsewhere (scripts, engines) are not dependencies.
    RUNS WHEN:    _dependency_lines() for package.json.
    PARAMS:       text: package.json text.
    RETURNS:      set of 1-based lines.
    TEST:         tests/test_review_rules_phase3b.py::test_o2_package_json_needs_lock_file
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    out: Set[int] = set()
    inside = False
    for i, ln in enumerate(text.splitlines(), 1):
        if NPM_BLOCK.search(ln):
            inside = True
        elif inside and ln.strip().startswith("}"):
            inside = False
        elif inside:
            out.add(i)
    return out


def _licence_problem(name: str, ctx: Context) -> str:
    """WHAT:       "" when the package's SPDX licence expression is allowed, else the reason.
    WHY:          SPDX expressions: OR = any part allowed, AND = every part allowed.
    RUNS WHEN:    PinnedDependency._finding().
    PARAMS:       name: package name; ctx: run context (known_licenses, license_allowlist).
    RETURNS:      "" / "licence … not allowed" (SURE) / "Licence unknown …" (SUSPECT).
    TEST:         tests/test_review_rules_phase3b.py::test_o2_unpinned_bad_licence_and_unknown
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    known = {k.lower().replace("_", "-"): v for k, v in ctx.config["known_licenses"].items()}
    expr = known.get(name.lower().replace("_", "-"))
    if expr is None:
        return f"Licence unknown: `{name}` is not in known_licenses, so a person must check its SPDX licence."
    allowed = set(ctx.config["license_allowlist"])
    parts = [p.strip("() ") for p in re.split(r"\s+OR\s+", expr)]
    ok = any(all(x.strip("() ") in allowed for x in re.split(r"\s+AND\s+", p)) for p in parts)
    return "" if ok else f"licence `{expr}` of `{name}` is not in the allow-list."


# ---------------------------------------------------------------- O3 environment and ports documented

class EnvDocumented(ChangeRule):
    """WHAT:       O3 (see module docstring).
    WHY:          spec O3: an undocumented variable or port is found only when a deploy fails.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "O3"
    group = "O"
    severity = BLOCK
    certainty = SURE
    algorithm = "set difference: env names / ports on added lines − words in README* and .env.example"
    standard = "The Twelve-Factor App, III. Config"
    title = "new environment variables and ports are documented"

    def detect_change(self, ctx: Context) -> List[Finding]:
        docs = " ".join(_read(ctx, p) for p in _files(ctx, ctx.config["env_doc_globs"]))
        ignore = ctx.config["env_ignore"]
        out: List[Finding] = []
        for d in ctx.diff_files:
            for line, item in _env_items(d, ctx):
                if not re.search(rf"\b{re.escape(item)}\b", docs) and not any(fnmatch.fnmatch(item, g) for g in ignore):
                    out.append(self.make(d.path, line, [Evidence(1, d.path, line, item, "DECL")],  # name only: values may be secrets
                                         f"`{item}` is new but neither README nor .env.example mentions it: whoever "
                                         "deploys this does not know to set it.",
                                         f"Add `{item}` with its meaning and default to .env.example or the README."))
        return out


def _env_items(d: FileDiff, ctx: Context) -> List[Tuple[int, str]]:
    """WHAT:       (line, env name or host port) read or published on the added lines of a file.
    WHY:          spec A3b O3 — Python env reads (syntax tree, so text in docstrings is not a read) and compose
                  environment / ports.
    RUNS WHEN:    EnvDocumented.detect_change(), per file.
    PARAMS:       d: file diff; ctx: run context.
    RETURNS:      list in line order.
    TEST:         tests/test_review_rules_phase3b.py::test_o3_new_env_and_port_must_be_documented
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new · AST for Python (a docstring example was reported, 03/12)"""
    name = PurePosixPath(d.path).name
    if d.status == "deleted" or _excluded(d.path, ctx) or _is_test(d.path):
        return []
    if name.endswith(".py"):
        return _py_env_reads(_read(ctx, d.path), set(d.added))
    if fnmatch.fnmatch(name, "*compose*.y*ml"):
        return _compose_items(d)
    return []


def _py_env_reads(text: str, added: Set[int]) -> List[Tuple[int, str]]:
    """WHAT:       (line, NAME) of os.getenv("NAME") / environ.get("NAME") / environ["NAME"] on added lines.
    WHY:          spec O3; the syntax tree ignores the same text inside strings and comments.
    RUNS WHEN:    _env_items() for Python files.
    PARAMS:       text: file text; added: added line numbers.
    RETURNS:      sorted list.
    TEST:         tests/test_review_rules_phase3b.py::test_o3_quiet_when_in_env_example
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    try:
        tree = ast.parse(text)
    except SyntaxError:  # E-PARSE reports it
        return []
    out = []
    for n in ast.walk(tree):
        key = _env_key(n)
        if key and n.lineno in added:
            out.append((n.lineno, key))
    return sorted(out)


def _env_key(n: ast.AST) -> str:
    """WHAT:       the env name a node reads (getenv / environ.get call or environ[...] subscript), else "".
    WHY:          the three read shapes of spec O3.
    RUNS WHEN:    _py_env_reads().
    PARAMS:       n: any node.
    RETURNS:      upper-case name or "".
    TEST:         tests/test_review_rules_phase3b.py::test_o3_new_env_and_port_must_be_documented
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    if isinstance(n, ast.Call) and ps.call_name(n).split(".")[-1] in ("getenv", "get") and n.args:
        is_env = ps.call_name(n).endswith(("getenv", "environ.get"))
        arg = n.args[0]
    elif isinstance(n, ast.Subscript) and getattr(n.value, "attr", getattr(n.value, "id", "")) == "environ":
        is_env, arg = True, n.slice
    else:
        return ""
    value = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else ""
    return value if is_env and re.fullmatch(r"[A-Z][A-Z0-9_]*", value) else ""


def _compose_items(d: FileDiff) -> List[Tuple[int, str]]:
    """WHAT:       (line, env name or host port) on added compose lines.
    WHY:          spec O3 — compose `environment:` entries and `ports:` host ports.
    RUNS WHEN:    _env_items() for compose files.
    PARAMS:       d: file diff.
    RETURNS:      list in line order.
    TEST:         tests/test_review_rules_phase3b.py::test_o3_new_env_and_port_must_be_documented
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    out = []
    for ln, t in sorted(d.added.items()):
        env, port = COMPOSE_ENV.match(t), COMPOSE_PORT.match(t)
        if env:
            out.append((ln, env.group(1) or env.group(2)))
        elif port:
            out.append((ln, port.group(1)))
    return out


RULES = [Pep8Names, HermeticTest]
CHANGE_RULES = [TextEncoding, TestReachesChange, PinnedDependency, EnvDocumented]
