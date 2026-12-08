"""Code rules on new / changed Python: types, magic numbers, debug leftovers, size and complexity, secrets, time,
mutable defaults, swallowed errors, network timeouts, shell injection, tests without assertions, unused imports.

WHAT:       One class per rule. Each uses an exact AST algorithm on the lines the change added (SURE), except the
            entropy secret check, which is an approximation (SUSPECT, never blocks alone).
WHY:        Code standard spec C1-C9, R1-R6, S4-S5, T3, N2 — what a machine can prove must not cost a reviewer.
RUNS WHEN:  engine.review(), per changed file.
AFFECTS:    Nothing on disk.
CAUTION:    Only added lines / changed blocks are judged (spec AC-02). Secrets are masked in evidence.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import ast
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set

from . import pysource as ps
from .core import SUSPECT, WARN, ChangedFile, Context, Evidence, Finding, RuleBase

TODO_OK = re.compile(r"\b(TODO|FIXME)\(\S+ \d{4}-\d{2}-\d{2}\)")
TODO_ANY = re.compile(r"\b(TODO|FIXME|XXX)\b")
UPPER = re.compile(r"^[A-Z][A-Z0-9_]*$")
TOKENISH = re.compile(r"^[A-Za-z0-9+/=_\-]+$")
MUTABLE = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)
LOG_CALLS = {"log", "debug", "info", "warning", "warn", "error", "exception", "critical", "print"}
MIN_COMMENTED_CODE = 3  # spec C5: a commented-out block is 3+ lines of code
MASK_KEEP = 4  # characters of a secret shown in evidence


def _parents(tree: ast.AST) -> Dict[int, ast.AST]:
    """WHAT:       child node id → parent node, for walking up from a literal.
    WHY:          C2 needs to know whether a number sits inside a NAMED constant assignment.
    RUNS WHEN:    MagicNumber.detect().
    PARAMS:       tree: the module.
    RETURNS:      dict keyed by id(node).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return {id(c): p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}


def _added_nodes(f: ChangedFile, types: tuple) -> List[ast.AST]:
    """WHAT:       nodes of the given types that start on an added line.
    WHY:          spec AC-02 — the per-line rules judge only new code.
    RUNS WHEN:    detect() of line-level rules.
    PARAMS:       f: the changed Python file; types: AST node classes.
    RETURNS:      matching nodes in walk order.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if f.tree is None:
        return []
    return [n for n in ast.walk(f.tree) if isinstance(n, types) and getattr(n, "lineno", 0) in f.added]


def _src(f: ChangedFile, line: int) -> str:
    """WHAT:       the stripped text of a line of the new file ("" when out of range).
    WHY:          evidence quotes the real line.
    RUNS WHEN:    every rule here.
    PARAMS:       f: file; line: 1-based line.
    RETURNS:      text.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return f.lines[line - 1].strip() if 0 < line <= len(f.lines) else ""


def _changed_funcs(f: ChangedFile, ctx: Context) -> List[ps.DefInfo]:
    """WHAT:       changed functions of the file (not classes), innermost owner per added line.
    WHY:          the function-level rules (C1, C7, R5) judge whole changed functions.
    RUNS WHEN:    detect() of those rules.
    PARAMS:       f: file; ctx: run context (small_nested_lines).
    RETURNS:      list of DefInfo.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if f.tree is None:
        return []
    defs = ps.changed_defs(ps.index_defs(f.tree), sorted(f.added), ctx.config["small_nested_lines"])
    return [d for d in defs if d.is_function]


class ParseError(RuleBase):
    """WHAT:       a changed Python file that does not parse is a finding (nothing else can be checked in it).
    WHY:          spec A4.1 N0 — a file the engine cannot read must never pass as clean.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "E-PARSE"
    group = "C"
    title = "Python file parses"
    algorithm = "ast.parse"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        if f.parse_error is None:
            return []
        ev = [Evidence(1, f.path, 0, f.parse_error, "SOURCE")]
        return [self.make(f.path, 0, ev, f"{f.path} does not parse: no rule could check it",
                          "fix the syntax error")]


class TypeHints(RuleBase):
    """WHAT:       C1 — every parameter (but self / cls) and the return of a changed function have a type.
    WHY:          spec C1: types are the cheapest documentation a tool can check.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "C1"
    title = "types on parameters and return"
    algorithm = "AST: arg.annotation / returns of changed functions"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d in _changed_funcs(f, ctx):
            if f.is_test and d.name.startswith("test"):  # test functions take fixtures, not typed API arguments
                continue
            gaps = _missing_types(d)
            if gaps:
                ev = [Evidence(1, f.path, d.node.lineno, _src(f, d.node.lineno), "DECL")]
                out.append(self.make(f.path, d.node.lineno, ev, f"`{d.qualname}`: no type for {', '.join(gaps)}",
                                     "add type hints, e.g. `def f(x: int) -> str:`"))
        return out


def _missing_types(d: ps.DefInfo) -> List[str]:
    """WHAT:       names of parameters without a type, plus "return" when the return type is missing.
    WHY:          C1's check, separate so the rule stays simple; __init__ may omit its return type.
    RUNS WHEN:    TypeHints.detect().
    PARAMS:       d: a function block.
    RETURNS:      list of names ([] = fully typed).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    gaps = [x.arg for x in ps.own_params(d) if x.annotation is None]
    return gaps + (["return"] if d.node.returns is None and d.name != "__init__" else [])


class MagicNumber(RuleBase):
    """WHAT:       C2 — a number literal on an added line that is not in allowed_numbers, not inside an
                  UPPER_CASE constant assignment and not explained by a comment on the same line.
    WHY:          spec C2: an unexplained number is a threshold nobody can find or change safely.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "C2"
    severity = WARN
    title = "no unexplained numbers"
    algorithm = "AST Constant on added lines + parent walk to the enclosing assignment"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and not f.is_test

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        allowed = set(ctx.config["allowed_numbers"])
        parents = _parents(f.tree) if f.tree else {}
        out = []
        for n in _added_nodes(f, (ast.Constant,)):
            v = n.value
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v in allowed:
                continue
            if "#" in f.added.get(n.lineno, "") or _in_named_constant(n, parents):
                continue
            ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SOURCE")]
            out.append(self.make(f.path, n.lineno, ev, f"number {v!r} has no name and no comment: the next "
                                 "person cannot tell what it means or where else it must change",
                                 "move it to an UPPER_CASE constant with a comment (unit · source · type)"))
        return out


def _in_named_constant(n: ast.AST, parents: Dict[int, ast.AST]) -> bool:
    """WHAT:       True when node n sits inside `NAME = ...` / `NAME: T = ...` with an UPPER_CASE target, or is
                  the default of a dataclass-style class attribute in UPPER_CASE, or a unary minus of such.
    WHY:          C2 allows numbers that already have a name.
    RUNS WHEN:    MagicNumber.detect().
    PARAMS:       n: the Constant node; parents: from _parents().
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    p = parents.get(id(n))
    while p is not None and not isinstance(p, (ast.stmt,)):
        p = parents.get(id(p))
    targets: List[ast.AST] = []
    if isinstance(p, ast.Assign):
        targets = p.targets
    elif isinstance(p, ast.AnnAssign):
        targets = [p.target]
    names = [t for tgt in targets for t in ast.walk(tgt) if isinstance(t, ast.Name)]
    return bool(names) and all(UPPER.match(t.id) for t in names)


class DebugLeftovers(RuleBase):
    """WHAT:       C5 — print() on an added line of a module that is not a command-line script, and blocks of 3+
                  commented-out lines that parse as code.
    WHY:          spec C5: debug output leaks data and noise; commented-out code is dead code nobody dares delete.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "C5"
    title = "no debug prints or commented-out code"
    algorithm = "AST print calls (module without __main__ guard) + ast.parse of consecutive comment lines"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        if f.tree is not None and not ps.has_main_guard(f.tree) and not f.is_test:
            for n in _added_nodes(f, (ast.Call,)):
                if ps.call_name(n) == "print":
                    ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SINK")]
                    out.append(self.make(f.path, n.lineno, ev, "print() in a library module: debug output that "
                                         "reaches users and logs", "remove it, or use logging"))
        for start, length in _commented_code_runs(f):
            ev = [Evidence(1, f.path, start, _src(f, start), "SOURCE")]
            out.append(self.make(f.path, start, ev, f"{length} lines of commented-out code: dead code that "
                                 "drifts from the real one", "delete it; git keeps history"))
        return out


def _commented_code_runs(f: ChangedFile) -> List[tuple]:
    """WHAT:       (first line, length) of each run of ≥ 3 consecutive added `#` lines whose text parses as Python
                  with at least one statement that is not a bare name or constant.
    WHY:          prose comments rarely parse as statements; code does.
    RUNS WHEN:    DebugLeftovers.detect().
    PARAMS:       f: file.
    RETURNS:      list of (line, length).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    groups: List[List[tuple]] = []
    for no in sorted(f.added):
        text = f.added[no].strip()
        if not text.startswith("#"):
            continue
        if groups and groups[-1][-1][0] == no - 1:
            groups[-1].append((no, text.lstrip("#").strip()))
        else:
            groups.append([(no, text.lstrip("#").strip())])
    return [(g[0][0], len(g)) for g in groups
            if len(g) >= MIN_COMMENTED_CODE and _parses_as_code("\n".join(t for _, t in g))]


def _parses_as_code(text: str) -> bool:
    """WHAT:       True when text parses and has a statement other than a bare expression of a name / constant.
    WHY:          separates commented-out code from prose.
    RUNS WHEN:    _commented_code_runs().
    PARAMS:       text: the joined comment lines.
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    try:
        body = ast.parse(text).body
    except SyntaxError:  # prose: not code, nothing to report
        return False
    return any(not (isinstance(s, ast.Expr) and isinstance(s.value, (ast.Name, ast.Constant))) for s in body)


class TodoOwner(RuleBase):
    """WHAT:       C6 — a new TODO / FIXME names a person and a date: `TODO(name YYYY-MM-DD): ...`.
    WHY:          spec C6: an anonymous TODO is never done.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "C6"
    severity = WARN
    kinds = ("python", "yaml", "dockerfile")
    title = "TODO has owner and date"
    algorithm = "anchored regex on added lines"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for no, text in sorted(f.added.items()):
            if TODO_ANY.search(text) and not TODO_OK.search(text) and "#" in text:
                ev = [Evidence(1, f.path, no, text.strip(), "SOURCE")]
                out.append(self.make(f.path, no, ev, "TODO without owner and date: nobody is responsible",
                                     "write `TODO(<person> YYYY-MM-DD): <what>`"))
        return out


class SizeComplexity(RuleBase):
    """WHAT:       C7 — a changed function longer than max_function_lines or with McCabe complexity above
                  max_complexity must give the reason in its CAUTION field.
    WHY:          spec C7: past these limits a function has more paths than its tests usually cover.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "C7"
    title = "function size and complexity"
    algorithm = "McCabe cyclomatic complexity on the AST + line count"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        cfg, out = ctx.config, []
        for d in _changed_funcs(f, ctx):
            length, cx = d.end - d.start + 1, ps.mccabe(d.node)
            if length <= cfg["max_function_lines"] and cx <= cfg["max_complexity"]:
                continue
            caution = ps.parse_block(d.doc, cfg["labels"]).get("caution", "").lower()
            if any(w in caution for w in cfg["long_reason_words"]):
                continue
            ev = [Evidence(1, f.path, d.start, f"{length} lines, complexity {cx} "
                           f"(limits {cfg['max_function_lines']} / {cfg['max_complexity']})", "DECL")]
            out.append(self.make(f.path, d.start, ev, f"`{d.qualname}` has {length} lines and complexity {cx}: "
                                 f"at least {cx} test cases are needed to cover its branches",
                                 "split it, or say in CAUTION why it must stay this size"))
        return out


def _entropy(s: str) -> float:
    """WHAT:       Shannon entropy of a string in bits per character.
    WHY:          spec C9 — random keys have high entropy; words and code do not.
    RUNS WHEN:    Secrets.detect().
    PARAMS:       s: the literal.
    RETURNS:      bits per character (0 for an empty string).
    SECURITY:     computes on the value, never stores or prints it.
    CAUTION:      An approximation: long random-looking ids also score high, so this alone is SUSPECT.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _mask(s: str) -> str:
    """WHAT:       first characters of a secret + its length, never the value.
    WHY:          evidence must not leak what it reports.
    RUNS WHEN:    Secrets.detect().
    PARAMS:       s: the secret-like text.
    RETURNS:      masked text.
    SECURITY:     the only place a secret-like value is turned into report text.
    CAUTION:      Keep MASK_KEEP small.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return f"{s[:MASK_KEEP]}…({len(s)} chars)"


def _known_patterns() -> list:
    """WHAT:       the secret patterns of the diff scanner (tk_scan.py), so both tools agree.
    WHY:          spec C9 — reuse the scanner, do not fork its patterns.
    RUNS WHEN:    Secrets.detect().
    RETURNS:      list of (label, compiled regex); [] when the scanner is not next to the engine.
    SECURITY:     patterns only, no values.
    CAUTION:      Imports scripts/tk_scan.py from the parent folder.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    here = str(Path(__file__).resolve().parents[1])
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import tk_scan  # noqa: E402 — the sibling scanner
    except ImportError:  # engine copied without the scanner: entropy check still runs
        return []
    return list(tk_scan.SECRET_PATTERNS)


class Secrets(RuleBase):
    """WHAT:       C9 — no secret on an added line: known key shapes (SURE) or a long high-entropy literal (SUSPECT).
    WHY:          spec C9: a pushed key is leaked forever, even after a revert.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "C9"
    standard = "CWE-798 (Use of Hard-coded Credentials)"
    asvs = ("v5.0.0-13.3.1",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    waivable = False
    kinds = ("python", "yaml", "dockerfile", "data", "docs", "unsupported")
    title = "no secrets"
    algorithm = "known key regexes + Shannon entropy of string literals"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        pats = _known_patterns()
        for no, text in sorted(f.added.items()):
            for label, rx in pats:
                m = rx.search(text)
                if m:
                    ev = [Evidence(1, f.path, no, f"{label}: {_mask(m.group(0))}", "SOURCE")]
                    out.append(self.make(f.path, no, ev, f"{label} in the change: anyone with read access has it",
                                         "remove it, rotate the key, read it from the environment"))
        out += self._entropy_hits(f, ctx)
        return out

    def _entropy_hits(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        """WHAT:       SUSPECT findings for long high-entropy string literals on added Python lines.
        WHY:          catches key shapes no regex knows.
        RUNS WHEN:    Secrets.detect().
        PARAMS:       f: file; ctx: config (entropy_min_length, entropy_bits).
        RETURNS:      findings, certainty SUSPECT.
        SECURITY:     values are masked in evidence.
        CAUTION:      SUSPECT never blocks alone (decision tree N3 → needs a person).
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        cfg, out = ctx.config, []
        for n in _added_nodes(f, (ast.Constant,)):
            v = n.value
            if isinstance(v, str) and len(v) >= cfg["entropy_min_length"] and TOKENISH.match(v) \
                    and _entropy(v) > cfg["entropy_bits"]:
                ev = [Evidence(1, f.path, n.lineno, f"literal {_mask(v)}, {_entropy(v):.2f} bits/char", "SOURCE")]
                out.append(self.make(f.path, n.lineno, ev, "a long random-looking literal: it may be a key",
                                     "if it is a secret, move it to the environment; if not, give it a name and "
                                     "a comment", certainty=SUSPECT))
        return out


class NaiveTime(RuleBase):
    """WHAT:       R1 — no `datetime.now()` without a time zone and no `utcnow()` on added lines.
    WHY:          spec R1: naive times shift by hours between machines and break ordering and billing.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "R1"
    group = "R"
    title = "time with a zone"
    algorithm = "AST calls *.now() without arguments, *.utcnow()"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for n in _added_nodes(f, (ast.Call,)):
            name = ps.call_name(n)
            last = name.split(".")[-1]
            if (last == "now" and "datetime" in name and not n.args and not n.keywords) or last == "utcnow":
                ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SOURCE")]
                out.append(self.make(f.path, n.lineno, ev, f"`{name}()` gives a time without a zone",
                                     "use `datetime.now(timezone.utc)`"))
        return out


class MutableDefault(RuleBase):
    """WHAT:       R5 — no list / dict / set default value on a changed function.
    WHY:          spec R5: the default is shared between calls; one call's data leaks into the next.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "R5"
    group = "R"
    title = "no mutable default arguments"
    algorithm = "AST defaults of changed functions"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d in _changed_funcs(f, ctx):
            a = d.node.args
            for default in a.defaults + [x for x in a.kw_defaults if x is not None]:
                if isinstance(default, MUTABLE) or (isinstance(default, ast.Call) and
                                                    ps.call_name(default) in ("list", "dict", "set")):
                    ev = [Evidence(1, f.path, default.lineno, _src(f, default.lineno), "DECL")]
                    out.append(self.make(f.path, default.lineno, ev, f"`{d.qualname}` has a mutable default: "
                                         "it is shared by every call", "default to None and create it inside"))
        return out


class SwallowedError(RuleBase):
    """WHAT:       R6 — a bare `except:` / `except Exception` / `except BaseException` on an added line must re-raise,
                  or log AND carry a comment saying why it is safe to continue.
    WHY:          spec R6: a swallowed error turns a crash into silent wrong results.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "R6"
    group = "R"
    title = "no swallowed errors"
    algorithm = "AST ExceptHandler: broad type, body has no raise, log call + comment check"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for h in _added_nodes(f, (ast.ExceptHandler,)):
            miss = _swallow_gaps(f, h) if _broad(h) else []
            if miss:
                ev = [Evidence(1, f.path, h.lineno, _src(f, h.lineno), "SINK")]
                out.append(self.make(f.path, h.lineno, ev, f"broad except with {' and '.join(miss)}: the error "
                                     "disappears", "catch the specific error, or log it and say in a comment why "
                                     "continuing is safe, or re-raise"))
        return out


def _swallow_gaps(f: ChangedFile, h: ast.ExceptHandler) -> List[str]:
    """WHAT:       what a broad handler lacks: [] when it re-raises, else "no log" and / or "no comment why".
    WHY:          R6's test, kept apart so each condition is visible.
    RUNS WHEN:    SwallowedError.detect().
    PARAMS:       f: file (for comment lines); h: the handler.
    RETURNS:      list of gaps.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    inner = [n for b in h.body for n in ast.walk(b)]
    if any(isinstance(n, ast.Raise) for n in inner):
        return []
    logs = any(isinstance(n, ast.Call) and ps.call_name(n).split(".")[-1] in LOG_CALLS for n in inner)
    comment = any("#" in _src(f, ln) for ln in range(h.lineno, (h.end_lineno or h.lineno) + 1))
    return [x for x, ok in (("no log", logs), ("no comment why", comment)) if not ok]


def _broad(h: ast.ExceptHandler) -> bool:
    """WHAT:       True for `except:` and `except Exception / BaseException` (alone or in a tuple).
    WHY:          R6 targets catch-all handlers only.
    RUNS WHEN:    SwallowedError.detect().
    PARAMS:       h: the handler.
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if h.type is None:
        return True
    names = [h.type] if not isinstance(h.type, ast.Tuple) else h.type.elts
    return any(isinstance(n, ast.Name) and n.id in ("Exception", "BaseException") for n in names)


class NetworkTimeout(RuleBase):
    """WHAT:       S4 — every network call on an added line passes `timeout=`.
    WHY:          spec S4: one hung server without a timeout hangs the whole worker.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S4"
    standard = "CWE-1088 (Synchronous Access of Remote Resource without Timeout)"
    asvs = ("v5.0.0-15.2.2",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    title = "network calls have a timeout"
    algorithm = "AST calls in config network_calls without a timeout keyword"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        net = ctx.config["network_calls"]
        for n in _added_nodes(f, (ast.Call,)):
            name = ps.call_name(n)
            root, last = name.split(".")[0], name.split(".")[-1]
            is_net = last == "urlopen" or (root in net and last in net[root])
            if is_net and not any(k.arg == "timeout" for k in n.keywords):
                ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SINK")]
                out.append(self.make(f.path, n.lineno, ev, f"`{name}` without timeout: a slow server blocks "
                                     "this call forever", f"pass `timeout=<seconds>` to `{name}`"))
        return out


class ShellInjection(RuleBase):
    """WHAT:       S5 — no `shell=True` in subprocess calls and no os.system / os.popen on added lines.
    WHY:          spec S5: a shell string with any outside value is command injection.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S5"
    standard = "CWE-78 (OS Command Injection)"
    asvs = ("v5.0.0-1.2.5",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    waivable = False
    title = "no shell command strings"
    algorithm = "AST: subprocess.* shell=True, os.system, os.popen"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for n in _added_nodes(f, (ast.Call,)):
            name = ps.call_name(n)
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in n.keywords)
            if (name.startswith("subprocess.") and shell) or name in ("os.system", "os.popen"):
                ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "SINK")]
                out.append(self.make(f.path, n.lineno, ev, f"`{name}` runs a shell string: a value containing "
                                     "`; rm -rf ~` runs too", "pass an argument list without shell=True",
                                     counterexample="name = 'x; rm -rf ~'"))
        return out


class TestWithoutAssert(RuleBase):
    """WHAT:       T3 — a new or changed test function asserts something (assert, pytest.raises, self.assert*).
    WHY:          spec T3: a test without a check passes whatever the code does.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "T3"
    group = "T"
    title = "tests assert"
    algorithm = "AST walk of changed test_* functions for Assert / raises / assert* calls"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and f.is_test

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for d in _changed_funcs(f, ctx):
            if not d.name.startswith("test"):
                continue
            checks = any(isinstance(n, ast.Assert) or (isinstance(n, ast.Call) and
                         ps.call_name(n).split(".")[-1].startswith(("assert", "raises", "expect")))
                         for n in ast.walk(d.node))
            if not checks:
                ev = [Evidence(1, f.path, d.node.lineno, _src(f, d.node.lineno), "DECL")]
                out.append(self.make(f.path, d.node.lineno, ev, f"`{d.qualname}` checks nothing: it passes "
                                     "even when the code is wrong", "assert the expected result"))
        return out


class UnusedImport(RuleBase):
    """WHAT:       N2 — a name imported on an added line is used somewhere in the module (code, string
                  annotations or __all__).
    WHY:          spec N2: unused imports hide real dependencies and slow every start.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "N2"
    group = "N"
    title = "no unused imports"
    algorithm = "symbol table: imported names minus referenced names"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        if f.tree is None or Path(f.path).name == "__init__.py":
            return []
        used = _used_names(f.tree)
        out = []
        for n in _added_nodes(f, (ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.ImportFrom) and n.module == "__future__":
                continue
            for alias in n.names:
                name = (alias.asname or alias.name).split(".")[0]
                if name != "*" and name not in used:
                    ev = [Evidence(1, f.path, n.lineno, _src(f, n.lineno), "DECL")]
                    out.append(self.make(f.path, n.lineno, ev, f"`{name}` is imported and never used",
                                         f"remove the import of `{name}`"))
        return out


def _used_names(tree: ast.AST) -> Set[str]:
    """WHAT:       every name the module reads: Name loads, roots of attribute chains, names inside string
                  annotations, and strings listed in __all__.
    WHY:          the "used" side of N2's set difference.
    RUNS WHEN:    UnusedImport.detect().
    PARAMS:       tree: the module.
    RETURNS:      set of names.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    nodes = list(ast.walk(tree))
    used: Set[str] = {n.id for n in nodes if isinstance(n, ast.Name)}
    anns = [a for n in nodes for a in (getattr(n, "annotation", None), getattr(n, "returns", None))]
    exports = [n.value for n in nodes if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "__all__" for t in n.targets)]
    for s in _strings(anns) + _strings(exports):
        used.update(re.findall(r"[A-Za-z_]\w*", s))
    return used


def _strings(nodes: List[Optional[ast.AST]]) -> List[str]:
    """WHAT:       every string constant inside the given nodes (None entries skipped).
    WHY:          string annotations and __all__ entries name imports without a Name node.
    RUNS WHEN:    _used_names().
    PARAMS:       nodes: annotation / __all__ value nodes, may contain None.
    RETURNS:      list of strings.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return [c.value for n in nodes if n is not None for c in ast.walk(n)
            if isinstance(c, ast.Constant) and isinstance(c.value, str)]


RULES = [ParseError, TypeHints, MagicNumber, DebugLeftovers, TodoOwner, SizeComplexity, Secrets, NaiveTime,
         MutableDefault, SwallowedError, NetworkTimeout, ShellInjection, TestWithoutAssert, UnusedImport]
