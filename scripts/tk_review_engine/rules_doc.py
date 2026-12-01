"""Comment block rules (spec fields 1-11): every new or changed function / class carries a complete, true block.

WHAT:       One class per field. Each finds the changed blocks (interval tree, pysource.changed_defs), parses the
            labelled comment block, and checks presence plus what a machine can prove: parameter names equal the
            signature (set difference both ways), raised exceptions are listed, CHANGED date and person match git,
            TEST points at a test that exists.
WHY:        Code standard spec fields 1-11: a reader must know what a function does, why, when it runs, what it
            touches, its parameters, who changed it and which test proves it — checked, not hoped for.
RUNS WHEN:  engine.review(), per changed Python file.
AFFECTS:    Nothing on disk.
CAUTION:    Presence and consistency only: whether the text is TRUE is still a reviewer's job (spec Limits).
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import ast
import datetime as dt
import re
from typing import Iterator, List, Optional, Set, Tuple

from . import pysource as ps
from .config import alias_of
from .core import SUSPECT, ChangedFile, Context, Evidence, Finding, RuleBase, chain

PARAM_NAME = re.compile(r"(?:^|;)\s*\**([A-Za-z_]\w*)\s*(?::|—| - )", re.M)
CHANGED_ENTRY = re.compile(r"(\d{4}-\d{2}-\d{2})\s*·\s*([^·\n]+?)\s*·\s*\S")
TEST_REF = re.compile(r"([\w./-]+\.py)::(\w+)")
EXC_NAME = re.compile(r"[A-Za-z_]\w*")


class DocRule(RuleBase):
    """WHAT:       shared walk for comment block rules: yields each changed block with its parsed fields.
    WHY:          eleven field rules must agree on which blocks are judged (spec AC-02, EC-07, EC-08).
    RUNS WHEN:    subclassed below; never registered itself.
    CAUTION:      Overrides of methods listed in config inherit_doc_methods are judged by their class block.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    group = "DOC"
    algorithm = "interval tree (changed block) + labelled block parser"

    def blocks(self, f: ChangedFile, ctx: Context) -> Iterator[Tuple[ps.DefInfo, dict]]:
        """WHAT:       (block, fields) for every changed block that must carry its own comment block.
        WHY:          one definition of "judged block" for all field rules.
        RUNS WHEN:    detect() of every subclass.
        PARAMS:       f: the changed Python file; ctx: run context (config).
        RETURNS:      iterator of (DefInfo, {field: text}).
        TEST:         tests/test_code_standard.py::test_doc_rule_fires_with_evidence
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        if f.tree is None:
            return
        cfg = ctx.config
        defs = ps.index_defs(f.tree)
        inherit = set(cfg["inherit_doc_methods"])
        for d in ps.changed_defs(defs, sorted(f.added), cfg["small_nested_lines"]):
            if d.parent_class and d.name in inherit and not d.doc:
                continue
            yield d, ps.parse_block(d.doc, cfg["labels"])

    def missing(self, f: ChangedFile, d: ps.DefInfo, label: str, why: str, fix: str) -> Finding:
        """WHAT:       a finding for a field that should be there and is not.
        WHY:          same evidence shape for every "missing field" rule (spec A6: role MISSING).
        RUNS WHEN:    detect() of subclasses.
        PARAMS:       f: file; d: the block; label: field label shown to the reader; why: harm; fix: remedy.
        RETURNS:      the finding.
        TEST:         tests/test_code_standard.py::test_doc_rule_fires_with_evidence
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        line = f.lines[d.start - 1].strip() if 0 < d.start <= len(f.lines) else d.qualname
        ev = chain(f.path, [(d.start, line, "DECL"),
              (d.doc_line, f"no `{label}:` in the comment block", "MISSING")])
        return self.make(f.path, d.start, ev, why.format(name=d.qualname), fix.format(name=d.qualname))


def _is_test_block(f: ChangedFile, d: ps.DefInfo) -> bool:
    """WHAT:       True for a test function or a test class in a test file (short block, spec EC-08).
    WHY:          tests need WHAT + WHY only.
    RUNS WHEN:    field rules other than WHAT / WHY.
    PARAMS:       f: file; d: block.
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return f.is_test and (d.name.startswith("test") or d.name.startswith("Test"))


def _public(d: ps.DefInfo) -> bool:
    """WHAT:       True for a public block (name without a leading underscore, or a dunder like __init__).
    WHY:          RUNS WHEN and TEST are required for public code only.
    RUNS WHEN:    DocRuns, DocTest.
    PARAMS:       d: block.
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return not d.name.startswith("_") or (d.name.startswith("__") and d.name.endswith("__"))


class DocWhat(DocRule):
    """WHAT:       field 1 — every changed function and class says what it does, in at most N lines.
    WHY:          spec field 1.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-WHAT"
    title = "WHAT present and short"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        limit = ctx.config["what_max_lines"]
        for d, fields in self.blocks(f, ctx):
            text = fields.get("what", "")
            if not text:
                out.append(self.missing(f, d, "WHAT", "`{name}` has no WHAT: the next reader must reverse-engineer "
                                        "the code to learn its purpose", "add `WHAT: <one sentence>` to the block "
                                        "of `{name}`"))
            elif len(text.splitlines()) > limit:
                ev = [Evidence(1, f.path, d.doc_line, f"WHAT has {len(text.splitlines())} lines", "DECL")]
                out.append(self.make(f.path, d.start, ev, f"WHAT of `{d.qualname}` is longer than {limit} lines: "
                                     "a summary nobody can scan", "keep WHAT to one sentence; move detail to CAUTION"))
        return out


class DocWhy(DocRule):
    """WHAT:       field 2 — WHY cites a spec (`@spec:` / SPEC-…) or gives a reason of at least N words.
    WHY:          spec field 2: without a reason, code gets deleted or copied for the wrong reason.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-WHY"
    title = "WHY cites a spec or a real reason"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        need = ctx.config["why_min_words"]
        for d, fields in self.blocks(f, ctx):
            text = fields.get("why", "")
            cites = bool(re.search(r"@spec:|\bSPEC-|\bspec\b", text, re.I))
            if not text:
                out.append(self.missing(f, d, "WHY", "`{name}` has no WHY: nobody can tell which requirement keeps "
                                        "it alive", "add `WHY: <spec id or reason>` to `{name}`"))
            elif not cites and len(text.split()) < need:
                ev = [Evidence(1, f.path, d.doc_line, f"WHY: {text}", "DECL")]
                out.append(self.make(f.path, d.start, ev, f"WHY of `{d.qualname}` is {len(text.split())} words and "
                                     f"cites no spec (need a spec id or ≥ {need} words)",
                                     "name the spec / acceptance criterion, or say the reason in a full sentence"))
        return out


class DocRuns(DocRule):
    """WHAT:       field 3 — public and decorated blocks say when they run (who calls them).
    WHY:          spec field 3: the entry points of a system must be findable from the code.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-RUNS"
    title = "RUNS WHEN on public code"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            decorated = bool(getattr(d.node, "decorator_list", []))
            if (_public(d) or decorated) and not _is_test_block(f, d) and "runs" not in fields:
                out.append(self.missing(f, d, "RUNS WHEN", "public `{name}` does not say when it runs: callers and "
                                        "side effects stay invisible", "add `RUNS WHEN: <caller / event>`"))
        return out


class DocParams(DocRule):
    """WHAT:       field 5 — the PARAMS field names exactly the parameters of the signature: set difference both
                  ways (missing = in signature, not documented; stale = documented, no longer in signature).
    WHY:          spec field 5: a parameter without meaning / unit is where callers pass the wrong thing; a stale
                  name proves the block was not updated with the code.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-PARAMS"
    title = "PARAMS match the signature"
    algorithm = "set difference: signature names vs documented names"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or _is_test_block(f, d):
                continue
            sig = {x.arg for x in ps.own_params(d)}
            documented = set(PARAM_NAME.findall(fields.get("params", "")))
            gaps = _param_gaps(sig, documented)
            if gaps:
                ev = chain(f.path, [(d.start, f"signature: {sorted(sig)}", "DECL"),
                      (d.doc_line, f"PARAMS documents: {sorted(documented)}", "MISSING")])
                out.append(self.make(f.path, d.start, ev, f"`{d.qualname}`: {gaps} — callers guess meaning and units",
                                     "under PARAMS write one `name: meaning (unit / range; trusted or not)` per "
                                     "parameter, and remove names that no longer exist"))
        return out


def _param_gaps(sig: Set[str], documented: Set[str]) -> str:
    """WHAT:       the two set differences as one sentence: undocumented parameters, then stale names.
    WHY:          DocParams' algorithm in one testable place.
    RUNS WHEN:    DocParams.detect().
    PARAMS:       sig: names in the signature; documented: names found under PARAMS.
    RETURNS:      "" when both sets are equal, else the sentence.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    lost, stale = sorted(sig - documented), sorted(documented - sig)
    parts = [f"parameters without a description {lost}"] if lost else []
    parts += [f"documented but not parameters {stale}"] if stale else []
    return "; ".join(parts)


class DocReturns(DocRule):
    """WHAT:       field 6 — a function that returns or yields a value (not None) has RETURNS.
    WHY:          spec field 6.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-RETURNS"
    title = "RETURNS when a value is returned"
    algorithm = "AST walk of the function's own nodes: return <value> / yield"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or _is_test_block(f, d) or "returns" in fields:
                continue
            hit = next((n for n in ps.own_nodes(d.node) if _returns_value(n)), None)
            if hit is not None:
                ev = chain(f.path, [(hit.lineno, f.lines[hit.lineno - 1].strip(), "SOURCE"),
                      (d.doc_line, "no `RETURNS:` in the comment block", "MISSING")])
                out.append(self.make(f.path, d.start, ev, f"`{d.qualname}` returns a value (line {hit.lineno}) "
                                     "but does not say what it is", "add `RETURNS: <what, shape, when empty>`"))
        return out


def _returns_value(n: ast.AST) -> bool:
    """WHAT:       True for `return <not None>`, `yield`, `yield from`.
    WHY:          DocReturns needs one exact definition of "returns a value".
    RUNS WHEN:    DocReturns.detect().
    PARAMS:       n: any node.
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if isinstance(n, (ast.Yield, ast.YieldFrom)):
        return True
    if isinstance(n, ast.Return) and n.value is not None:
        return not (isinstance(n.value, ast.Constant) and n.value.value is None)
    return False


class DocRaises(DocRule):
    """WHAT:       field 7 — every exception type raised directly by the function is named under RAISES.
    WHY:          spec field 7: callers cannot catch what nobody told them about.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-RAISES"
    title = "RAISES lists raised exceptions"
    algorithm = "AST walk: `raise X(...)` types minus names under RAISES"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or _is_test_block(f, d):
                continue
            listed = set(EXC_NAME.findall(fields.get("raises", "")))
            for n in ps.own_nodes(d.node):
                exc = _raised_type(n)
                if exc and exc not in listed:
                    ev = chain(f.path, [(n.lineno, f.lines[n.lineno - 1].strip(), "SOURCE"),
                          (d.doc_line, f"RAISES lists {sorted(listed) or 'nothing'}", "MISSING")])
                    out.append(self.make(f.path, n.lineno, ev, f"`{d.qualname}` raises {exc} (line {n.lineno}) "
                                         "without saying so: callers do not know to catch it",
                                         f"add `{exc}` and when it happens under RAISES"))
        return out


def _raised_type(n: ast.AST) -> Optional[str]:
    """WHAT:       the exception type name of `raise X` / `raise X(...)` / `raise mod.X(...)`; None otherwise.
    WHY:          DocRaises' source; a bare `raise` re-raises and needs no entry.
    RUNS WHEN:    DocRaises.detect().
    PARAMS:       n: any node.
    RETURNS:      the type name or None.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if not isinstance(n, ast.Raise) or n.exc is None:
        return None
    e = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
    if isinstance(e, ast.Attribute):
        return e.attr
    return e.id if isinstance(e, ast.Name) else None


class DocAffects(DocRule):
    """WHAT:       field 4 — a function that writes, deletes, runs a process, sends over the network or changes a
                  global says what it AFFECTS.
    WHY:          spec field 4: side effects are what break other code; they must be visible at the definition.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-AFFECTS"
    title = "AFFECTS on side effects"
    algorithm = "AST walk: calls in config affects_calls / affects_roots, open() for writing, global / nonlocal"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or _is_test_block(f, d) or "affects" in fields:
                continue
            hit = next((n for n in ps.own_nodes(d.node) if _side_effect(n, ctx)), None)
            if hit is not None:
                ev = chain(f.path, [(hit.lineno, f.lines[hit.lineno - 1].strip(), "SINK"),
                      (d.doc_line, "no `AFFECTS:` in the comment block", "MISSING")])
                out.append(self.make(f.path, d.start, ev, f"`{d.qualname}` has a side effect (line {hit.lineno}) "
                                     "that its block does not declare", "add `AFFECTS: <what changes, where>`"))
        return out


def _side_effect(n: ast.AST, ctx: Context) -> bool:
    """WHAT:       True when node n changes something outside the function.
    WHY:          DocAffects' test, driven by config lists so a repo can add its own writers.
    RUNS WHEN:    DocAffects.detect().
    PARAMS:       n: any node; ctx: run context (config).
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if isinstance(n, (ast.Global, ast.Nonlocal)):
        return True
    if not isinstance(n, ast.Call):
        return False
    name = ps.call_name(n)
    root, last = name.split(".")[0], name.split(".")[-1]
    if last in ctx.config["affects_calls"] or last in ctx.config["affects_roots"].get(root, []):
        return True
    return name == "open" and any(isinstance(a, ast.Constant) and isinstance(a.value, str)
                                  and set(a.value) & set("wax+") for a in n.args[1:])


def _touches_secret(d: ps.DefInfo, ctx: Context) -> Optional[ast.AST]:
    """WHAT:       the first node of the function that touches a secret-like name or a network / SQL call.
    WHY:          spec fields 8 and 10: such functions must state SECURITY and CAUTION.
    RUNS WHEN:    DocSecurity, DocCaution.
    PARAMS:       d: the block; ctx: run context (secret_name_pattern, network_calls).
    RETURNS:      the node, or None.
    SECURITY:     only reads names; never evaluates or prints values.
    CAUTION:      Name matching is broad on purpose (a false alarm costs one line of comment).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    pat = re.compile(ctx.config["secret_name_pattern"])
    for n in ps.own_nodes(d.node):
        word = getattr(n, "id", None) or getattr(n, "attr", None) or getattr(n, "arg", None)
        if isinstance(word, str) and pat.search(word):
            return n
        if isinstance(n, ast.Call) and ps.call_name(n).split(".")[-1] in ("execute", "executemany", "urlopen"):
            return n
    return None


class DocSecurity(DocRule):
    """WHAT:       field 10 — a function touching secrets, tokens, tenants, SQL or the network has SECURITY.
    WHY:          spec field 10: say how tenants stay apart, that secrets are not logged, how input is checked.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-SECURITY"
    group = "S"
    title = "SECURITY on sensitive code"
    algorithm = "AST walk: names matching secret_name_pattern, execute / urlopen calls"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or _is_test_block(f, d) or "security" in fields:
                continue
            hit = _touches_secret(d, ctx)
            if hit is not None:
                ev = chain(f.path, [(hit.lineno, f.lines[hit.lineno - 1].strip(), "SOURCE"),
                      (d.doc_line, "no `SECURITY:` in the comment block", "MISSING")])
                out.append(self.make(f.path, d.start, ev, f"`{d.qualname}` touches sensitive data or calls out "
                                     f"(line {hit.lineno}) without a SECURITY note", "add `SECURITY: <tenant "
                                     "isolation / no secret in logs / input checked how>`"))
        return out


class DocCaution(DocRule):
    """WHAT:       field 8 — the same sensitive functions also carry CAUTION (limits, assumptions, what to re-check).
    WHY:          spec field 8.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-CAUTION"
    title = "CAUTION on sensitive code"
    algorithm = "same trigger as DOC-SECURITY"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if d.is_function and not _is_test_block(f, d) and "caution" not in fields and _touches_secret(d, ctx):
                out.append(self.missing(f, d, "CAUTION", "`{name}` touches sensitive data with no CAUTION: limits "
                                        "and assumptions stay in the author's head", "add `CAUTION: <limits, "
                                        "assumptions, what else must change with this>`"))
        return out


class DocChanged(DocRule):
    """WHAT:       field 9 — the newest CHANGED entry is `YYYY-MM-DD · person · task`, its date is the commit date
                  (± tolerance) and its person is the commit author (through author_alias).
    WHY:          spec field 9: "who changed this, when" is read from the code, and git proves it.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 2 · edit: date per block from git blame when given"""
    id = "DOC-CHANGED"
    title = "CHANGED matches git date and author"
    algorithm = "regex entries, max date, compare with git author / date (per block via blame when available)"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        file_level = ctx.author_of(f.path) if ctx.author_of else ("", ctx.today.isoformat())
        tol = dt.timedelta(days=ctx.config["changed_date_tolerance_days"])
        for d, fields in self.blocks(f, ctx):
            if _is_test_block(f, d):  # spec EC-08: tests carry WHAT + WHY only
                continue
            author, date = ctx.blame(f.path, d.start, d.end) if ctx.blame else file_level
            expected = alias_of(author, ctx.config) if author else ""
            entries = CHANGED_ENTRY.findall(fields.get("changed", ""))
            if not entries:
                out.append(self.missing(f, d, "CHANGED", "`{name}` has no `CHANGED: YYYY-MM-DD · person · task` "
                                        "entry: nobody can tell who changed it or when", "add `CHANGED: "
                                        f"{date} · {expected or '<author>'} · <task / spec> · new|edit`"))
                continue
            day, person = max(entries)
            bad = _changed_problem(day, person.strip(), date, expected, tol)
            if bad:
                ev = chain(f.path, [(d.doc_line, f"CHANGED newest: {day} · {person}", "DECL"),
                      (0, f"git: {date} · {expected or '?'}", "SOURCE")])
                out.append(self.make(f.path, d.start, ev, f"`{d.qualname}`: {bad}",
                                     f"add a CHANGED line `{date} · {expected} · <task> · edit` for this change"))
        return out


def _changed_problem(day: str, person: str, date: str, expected: str, tol: dt.timedelta) -> str:
    """WHAT:       why the newest CHANGED entry disagrees with git, or "" when it agrees.
    WHY:          keeps DocChanged.detect() readable and testable.
    RUNS WHEN:    DocChanged.detect().
    PARAMS:       day: entry date; person: entry person; date: git date (ISO); expected: expected person;
                  tol: allowed date gap.
    RETURNS:      a sentence, or "".
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    try:
        gap = abs(dt.date.fromisoformat(day) - dt.date.fromisoformat(date[:len("YYYY-MM-DD")]))
    except ValueError:
        return f"date {day!r} is not a real date"
    if gap > tol:
        return f"newest CHANGED is {day} but this change is from {date[:len('YYYY-MM-DD')]}: the block was not updated"
    if expected and person != expected:
        return f"CHANGED names {person!r} but git says the author is {expected!r}"
    return ""


class DocTest(DocRule):
    """WHAT:       field 11 — public non-test functions point at a test `path::name` that exists and defines it.
    WHY:          spec field 11: a claim of "tested" must be checkable in one step.
    RUNS WHEN:    engine.review().
    CAUTION:      Pointers into config private_test_paths that are absent (CI of a repo that keeps tests private)
                  cannot be verified: they are reported as SUSPECT, never as proven.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "DOC-TEST"
    group = "T"
    title = "TEST points at a real test"
    algorithm = "regex path::name, file exists, AST of the test file defines name"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d, fields in self.blocks(f, ctx):
            if not d.is_function or f.is_test or not _public(d) or d.name.startswith("__"):
                continue
            refs = TEST_REF.findall(fields.get("test", ""))
            if not refs:
                out.append(self.missing(f, d, "TEST", "public `{name}` names no test: nobody can re-run the proof",
                                        "add `TEST: tests/<file>.py::<test name>`"))
                continue
            for path, name in refs:
                problem, sure = _test_problem(ctx, path, name)
                if problem:
                    ev = chain(f.path, [(d.doc_line, f"TEST: {path}::{name}", "DECL")])
                    ev.append(Evidence(len(ev) + 1, path, 0, problem, "MISSING"))
                    out.append(self.make(f.path, d.start, ev, f"`{d.qualname}`: {problem}",
                                         "point TEST at an existing test that calls this function",
                                         certainty=None if sure else SUSPECT))
        return out


def _test_problem(ctx: Context, path: str, name: str) -> Tuple[str, bool]:
    """WHAT:       ("", True) when `path` exists and defines `name`; else (reason, provable).
    WHY:          DocTest's check; a private test path that is absent cannot be proven wrong here.
    RUNS WHEN:    DocTest.detect().
    PARAMS:       ctx: run context (root, private_test_paths); path: repo-relative test file; name: test name.
    RETURNS:      (reason or "", True when the reason is proven).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 2 · edit: tk-allow S8 on the parse-error text"""
    p = ctx.root / path
    if not p.is_file():
        private = any(path.startswith(x) for x in ctx.config["private_test_paths"])
        return (f"test file {path} not found" + (" (private tests: not verifiable here)" if private else ""),
                not private)
    try:
        tree = ast.parse(p.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError) as e:  # an unreadable test file is itself the finding
        # tk-allow: S8 — the parse error goes into the review report for the author, not into an HTTP response (LilCheesy, until 2027-12-01)
        return f"test file {path} does not parse: {e}", True
    names = {n.name for n in ast.walk(tree) if isinstance(n, ps.FUNC_TYPES)}
    return ("", True) if name in names else (f"{path} has no test named {name}", True)


RULES = [DocWhat, DocWhy, DocRuns, DocParams, DocReturns, DocRaises, DocAffects, DocSecurity, DocCaution,
         DocChanged, DocTest]
