"""Taint rules S3, S5P, S6, S8 (Python, through TaintEngine) and S7 (JavaScript, line patterns).

WHAT:       S3 — SQL text built from strings (f-string, +, %, .format) or from user input reaches execute().
            S5P — a path from the user reaches open() / read / write / FileResponse without a sanitizer or a prefix
            check. S6 — a secret (variable / attribute / header named like a key, token, password) reaches a log,
            print, a route's return or an HTTPException. S8 — exception text (str(e), traceback) reaches an HTTP
            response. S7 — a value is written into innerHTML / outerHTML / insertAdjacentHTML without an escape call.
WHY:        Code standard spec S3, S5, S6, S7, S8 + A3b, A12 step 3: every finding shows source → lines → sink.
RUNS WHEN:  engine.review(): S3 / S5P / S6 / S8 per changed Python file (functions that touch added lines);
            S7 once per change over added lines of JS / HTML files.
AFFECTS:    Nothing on disk.
CAUTION:    Python rules are intraprocedural (one function at a time). User input = parameters of route handlers
            and request.* / input(). S7 is SUSPECT: JavaScript has no syntax tree here (spec A0.6), so it never
            blocks alone. Lists of sinks / sanitizers / secret names are config keys (standard.json).
CHANGED:    2026-12-01 · LilCheesy · code standard phase 2 · new
"""
from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

from .core import BLOCK, SURE, SUSPECT, ChangedFile, Context, Evidence, Finding, RuleBase
from .rules_sec import _route
from .rules_text import ChangeRule
from .taint import Taint, TaintEngine, call_name

REQUEST_NAMES = ("request", "req")
REQUEST_PARTS = ("json", "form", "body", "get_json", "query_params", "path_params", "args", "headers", "cookies",
                 "files", "values", "data")
TRACEBACK_CALLS = ("format_exc", "format_exception", "format_tb", "format_stack")
RESPONSE_CALLS = ("HTTPException", "JSONResponse", "Response", "PlainTextResponse", "HTMLResponse")
LOG_CALLS = ("debug", "info", "warning", "warn", "error", "exception", "critical", "log")
JS_EXT = (".js", ".ts", ".jsx", ".tsx", ".html", ".vue")
JS_HTML_SINK = re.compile(r"\.(innerHTML|outerHTML)\s*\+?=\s*(?P<val>.+)|insertAdjacentHTML\(\s*[^,]+,\s*(?P<adj>.+)\)")


def changed_functions(f: ChangedFile) -> List[ast.AST]:
    """WHAT:       functions (any depth) whose lines include an added line.
    WHY:          spec AC-02 — only changed code is judged; data flow needs the whole function.
    RUNS WHEN:    every Python taint rule.
    PARAMS:       f: the changed file (parsed).
    RETURNS:      function nodes in source order.
    TEST:         tests/test_review_rules_phase2.py::test_s3_parameterised_query_is_quiet
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    added = set(f.added)
    fns = [n for n in ast.walk(f.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return sorted((n for n in fns if added & set(range(n.lineno, (n.end_lineno or n.lineno) + 1))),
                  key=lambda n: n.lineno)


def user_seeds(fn: ast.AST, cfg: dict) -> Dict[str, Taint]:
    """WHAT:       taint at entry: every parameter of a route handler (route decorator from config).
    WHY:          route parameters are the request — the user controls them.
    RUNS WHEN:    S3, S5P.
    PARAMS:       fn: function node; cfg: config (route_methods).
    RETURNS:      {parameter: Taint}; {} for functions that are not routes.
    TEST:         tests/test_review_rules_phase2.py::test_s5p_user_path_to_open_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    if _route(fn, cfg["route_methods"]) is None:
        return {}
    params = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    return {a.arg: Taint(fn.lineno, f"route parameter `{a.arg}`", (), 0) for a in params if a.arg not in ("self", "cls")}


def user_source(expr: ast.AST) -> Optional[Taint]:
    """WHAT:       Taint for request.* reads and input(), else None.
    WHY:          user input that does not come in as a route parameter.
    RUNS WHEN:    TaintEngine of S3, S5P.
    PARAMS:       expr: expression.
    RETURNS:      Taint or None.
    TEST:         tests/test_review_rules_phase2.py::test_s5p_user_path_to_open_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    if call_name(expr) == "input":
        return Taint(expr.lineno, "input()", (), 0)
    node = expr.func if isinstance(expr, ast.Call) else expr
    if isinstance(node, ast.Attribute) and node.attr in REQUEST_PARTS and getattr(node.value, "id", "") in REQUEST_NAMES:
        return Taint(expr.lineno, f"request.{node.attr}", (), 0)
    return None


def _built_string(expr: ast.AST) -> Optional[Taint]:
    """WHAT:       Taint for a string built from values: f-string with a value, str + / %, "...".format(...).
    WHY:          spec S3 — SQL text must be a constant with parameters, never assembled.
    RUNS WHEN:    TaintEngine of S3.
    PARAMS:       expr: expression.
    RETURNS:      Taint (origin names the interpolated variables) or None.
    TEST:         tests/test_review_rules_phase2.py::test_s3_concat_without_user_input_still_flagged
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    names = sorted({n.id for n in ast.walk(expr) if isinstance(n, ast.Name)})
    how = _build_kind(expr, bool(names))
    return Taint(expr.lineno, f"{how} with {', '.join(names) or 'values'}", (), 0) if how else None


def _is_text(node: ast.AST) -> bool:
    """WHAT:       True for a string literal or an f-string.
    WHY:          `"…" + x` builds text, `a + b` on numbers does not (spec S3 only cares about SQL text).
    RUNS WHEN:    _build_kind().
    PARAMS:       node: operand.
    RETURNS:      bool.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    return isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str))


def _build_kind(expr: ast.AST, has_names: bool) -> str:
    """WHAT:       "f-string", "+", "%", ".format" when expr assembles text from values, else "".
    WHY:          keeps _built_string() under the complexity limit (spec C7).
    RUNS WHEN:    _built_string().
    PARAMS:       expr: expression; has_names: True when a variable appears inside it.
    RETURNS:      the kind or "".
    TEST:         tests/test_review_rules_phase2.py::test_s3_concat_without_user_input_still_flagged
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    if isinstance(expr, ast.JoinedStr):
        return "f-string" if any(isinstance(v, ast.FormattedValue) for v in expr.values) else ""
    if isinstance(expr, ast.BinOp):
        return _binop_kind(expr, has_names)
    is_format = call_name(expr) == "format" and isinstance(getattr(expr.func, "value", None), ast.Constant)
    return ".format" if is_format else ""


def _binop_kind(expr: ast.BinOp, has_names: bool) -> str:
    """WHAT:       "+" or "%" when a binary operation joins text with a variable, else "".
    WHY:          keeps _build_kind() under the complexity limit (spec C7).
    RUNS WHEN:    _build_kind().
    PARAMS:       expr: the operation; has_names: True when a variable appears in it.
    RETURNS:      the kind or "".
    TEST:         tests/test_review_rules_phase2.py::test_s3_concat_without_user_input_still_flagged
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    ops = {ast.Add: "+", ast.Mod: "%"}
    kind = ops.get(type(expr.op), "")
    return kind if kind and has_names and (_is_text(expr.left) or _is_text(expr.right)) else ""


class TaintRule(RuleBase):
    """WHAT:       base of the Python taint rules: runs TaintEngine per changed function and reports sinks whose
                  value is tainted, with the chain source → via lines → sink.
    WHY:          one shape for S3 / S5P / S6 / S8 (spec A3, A6).
    RUNS WHEN:    engine.review(), per changed non-test Python file.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    group = "S"
    severity = BLOCK
    certainty = SURE
    counter = None  # counterexample text, when the rule has a typical breaking input
    opaque_calls = False  # True: a call's result is clean unless it is a pass-through call (S6)

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and not f.is_test and f.tree is not None

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        for fn in changed_functions(f):
            eng = TaintEngine(fn, lambda e: self.source(e, fn, ctx), self.sanitizers(ctx), self.seeds(fn, ctx),
                              self.opaque_calls, set(ctx.config["taint_pass_calls"]))
            states = eng.run()
            for node, s in sorted(eng.graph.stmt.items()):
                if s is None:
                    continue
                for sink_expr, label in self.sinks(s, fn, ctx):
                    t = eng.taint_of(sink_expr, states.get(node, {}))
                    if t is not None:
                        out.append(self.report(f, s, t, label))
                        break
        return out

    def source(self, expr: ast.AST, fn: ast.AST, ctx: Context) -> Optional[Taint]:
        """WHAT:       rule-specific source test for one expression.
        WHY:          each rule defines what "tainted" means.
        RUNS WHEN:    TaintEngine.taint_of().
        PARAMS:       expr: expression; fn: the function; ctx: run context.
        RETURNS:      Taint or None.
        TEST:         tests/test_review_rules_phase2.py::test_phase2_rules_listed
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return None

    def seeds(self, fn: ast.AST, ctx: Context) -> Dict[str, Taint]:
        """WHAT:       taint at function entry (default: none).
        WHY:          route rules seed the parameters.
        RUNS WHEN:    detect().
        PARAMS:       fn: function; ctx: run context.
        RETURNS:      {name: Taint}.
        TEST:         tests/test_review_rules_phase2.py::test_phase2_rules_listed
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return {}

    def sanitizers(self, ctx: Context) -> Set[str]:
        """WHAT:       call names whose result is clean for this rule (default: none).
        WHY:          a value passed through an escape / mask function stops being dangerous.
        RUNS WHEN:    detect().
        PARAMS:       ctx: run context.
        RETURNS:      names.
        TEST:         tests/test_review_rules_phase2.py::test_phase2_rules_listed
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return set()

    def sinks(self, s: ast.stmt, fn: ast.AST, ctx: Context) -> List[tuple]:
        """WHAT:       (expression to test, sink label) pairs of a statement.
        WHY:          each rule names its dangerous places.
        RUNS WHEN:    detect(), per statement.
        PARAMS:       s: statement; fn: function; ctx: run context.
        RETURNS:      list of (expr, label).
        TEST:         tests/test_review_rules_phase2.py::test_phase2_rules_listed
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return []

    def certainty_of(self, t: Taint) -> str:
        """WHAT:       certainty of a finding from its taint (default: the rule's).
        WHY:          S6 lowers it after renames.
        RUNS WHEN:    report().
        PARAMS:       t: the taint at the sink.
        RETURNS:      SURE | SUSPECT.
        TEST:         tests/test_review_rules_phase2.py::test_s6_two_renames_is_suspect
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return self.certainty

    def report(self, f: ChangedFile, s: ast.stmt, t: Taint, label: str) -> Finding:
        """WHAT:       the finding: SOURCE at the origin, PASS_THROUGH per assignment, SINK at the statement.
        WHY:          spec A6 — the chain is the explanation.
        RUNS WHEN:    detect().
        PARAMS:       f: file; s: sink statement; t: taint at the sink; label: sink description.
        RETURNS:      the finding.
        TEST:         tests/test_review_rules_phase2.py::test_s3_fstring_sql_from_route_param_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        code = lambda ln: f.lines[ln - 1].strip() if 0 < ln <= len(f.lines) else ""  # noqa: E731
        steps = [(t.origin_line, code(t.origin_line), "SOURCE")] + [(ln, code(ln), "PASS_THROUGH") for ln in t.via
                                                                    if ln != s.lineno]
        steps.append((s.lineno, code(s.lineno), "SINK"))
        ev = [Evidence(i, f.path, ln, c, role) for i, (ln, c, role) in enumerate(steps, 1)]
        path = " → ".join(str(x[0]) for x in steps)
        why = f"{t.origin} (line {t.origin_line}) reaches {label} (line {s.lineno}) by {path}: {self.harm}"
        return self.make(f.path, s.lineno, ev, why, self.fix_text, self.counter, self.certainty_of(t))

    harm = ""
    fix_text = "-"


def _args(call: ast.Call) -> List[ast.AST]:
    """WHAT:       positional and keyword argument values of a call.
    WHY:          a secret or an error text can leak through any argument, positional or keyword.
    RUNS WHEN:    sink collectors.
    PARAMS:       call: the call.
    RETURNS:      expressions.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    return list(call.args) + [k.value for k in call.keywords]


def _calls_in(s: ast.stmt) -> List[ast.Call]:
    """WHAT:       calls inside a simple statement (compound statements contribute only their header).
    WHY:          a call inside an if body belongs to its own node of the graph.
    RUNS WHEN:    sink collectors.
    PARAMS:       s: statement.
    RETURNS:      call nodes.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    heads = {ast.If: "test", ast.While: "test", ast.For: "iter", ast.AsyncFor: "iter"}
    root = getattr(s, heads[type(s)]) if type(s) in heads else None if isinstance(s, (ast.Try, ast.With)) else s
    return [n for n in ast.walk(root) if isinstance(n, ast.Call)] if root is not None else []


class SqlBuilt(TaintRule):
    """WHAT:       S3 (see module docstring).
    WHY:          spec S3: assembled SQL is injection; parameters are not.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S3"
    standard = "CWE-89 (SQL Injection)"
    asvs = ("v5.0.0-1.2.4",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    algorithm = "taint (worklist): built strings and user input → first argument of execute()"
    title = "SQL is a constant with parameters, never assembled from strings"
    harm = "SQL assembled from values runs whatever the value contains (SQL injection)."
    fix_text = "Write the SQL as a constant with placeholders (? or %s) and pass the values as the parameters tuple."
    counter = "value = \"x' OR '1'='1\""

    def source(self, expr: ast.AST, fn: ast.AST, ctx: Context) -> Optional[Taint]:
        return _built_string(expr) or user_source(expr)

    def seeds(self, fn: ast.AST, ctx: Context) -> Dict[str, Taint]:
        return user_seeds(fn, ctx.config)

    def sinks(self, s: ast.stmt, fn: ast.AST, ctx: Context) -> List[tuple]:
        return [(c.args[0], f"`{call_name(c)}()`") for c in _calls_in(s)
                if call_name(c) in ctx.config["sql_exec_calls"] and c.args]


class PathFromUser(TaintRule):
    """WHAT:       S5P (see module docstring) — the path part of spec S5 (the shell part is rule S5).
    WHY:          spec S5: a user path without a prefix check reads or writes any file (`../`).
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S5P"
    standard = "CWE-22 (Path Traversal)"
    asvs = ("v5.0.0-5.3.2",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    algorithm = "taint (worklist): user input → file open / read / write / send, sanitizers and prefix checks clean"
    title = "paths from the user are checked against a base folder before use"
    harm = "a path from the user can climb out of the intended folder and read or overwrite any file."
    fix_text = ("Resolve the path and check it stays under the base folder (Path.resolve() + is_relative_to), or "
                "use a sanitizer from path_sanitizers.")
    counter = "name = '../../etc/passwd'"

    def source(self, expr: ast.AST, fn: ast.AST, ctx: Context) -> Optional[Taint]:
        return user_source(expr)

    def seeds(self, fn: ast.AST, ctx: Context) -> Dict[str, Taint]:
        return user_seeds(fn, ctx.config)

    def sanitizers(self, ctx: Context) -> Set[str]:
        return set(ctx.config["path_sanitizers"])

    def sinks(self, s: ast.stmt, fn: ast.AST, ctx: Context) -> List[tuple]:
        out = []
        for c in _calls_in(s):
            if call_name(c) in ctx.config["path_sinks"]:
                recv = c.func.value if isinstance(c.func, ast.Attribute) else None
                out += [(e, f"`{call_name(c)}()`") for e in ([recv] if recv is not None else []) + list(c.args[:1])]
        return out


class SecretLeak(TaintRule):
    """WHAT:       S6 (see module docstring).
    WHY:          spec S6: logs and responses are read by many people and systems; secrets must not reach them.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S6"
    standard = "CWE-532 (Insertion of Sensitive Information into Log File)"
    asvs = ("v5.0.0-16.2.5",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    algorithm = "taint (worklist): secret-named values → log / print / route return / HTTPException"
    title = "secrets never reach logs, prints or responses"
    harm = "the secret is written where many people and systems can read it."
    fix_text = "Log that the secret is set (bool) or a masked form (mask / redact), never the value."
    SUSPECT_HOPS = 2  # spec A3b S6: after 2 renames the name link is weak
    opaque_calls = True  # a token passed INTO a check is not returned by it (false alarm found 01/12/2026)

    def source(self, expr: ast.AST, fn: ast.AST, ctx: Context) -> Optional[Taint]:
        name = getattr(expr, "id", None) or getattr(expr, "attr", None)
        if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Constant):
            name = str(expr.slice.value)
        if isinstance(expr, (ast.Name, ast.Attribute, ast.Subscript)) and name and self._secret(name, ctx):
            return Taint(expr.lineno, f"secret `{name}`", (), 0)
        return None

    @staticmethod
    def _secret(name: str, ctx: Context) -> bool:
        """WHAT:       True when a name looks like a secret and not like an id / version / count.
        WHY:          `token` is a secret, `token_version` is not.
        RUNS WHEN:    source().
        PARAMS:       name: variable / attribute / key name; ctx: config patterns.
        RETURNS:      bool.
        TEST:         tests/test_review_rules_phase2.py::test_s6_masked_boolean_and_non_secret_names_quiet
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        cfg = ctx.config
        return bool(re.search(cfg["secret_var_pattern"], name)) and not re.search(cfg["secret_var_exclude"], name)

    def sanitizers(self, ctx: Context) -> Set[str]:
        return set(ctx.config["secret_sanitizers"])

    def sinks(self, s: ast.stmt, fn: ast.AST, ctx: Context) -> List[tuple]:
        out = []
        for c in _calls_in(s):
            name = call_name(c)
            recv = getattr(getattr(c.func, "value", None), "id", "")
            if name == "print" or (name in LOG_CALLS and recv.lower().endswith(("log", "logger", "logging"))):
                out += [(a, f"`{name}()`") for a in _args(c) if not isinstance(a, ast.Constant)]
            elif name in RESPONSE_CALLS:
                out += [(a, f"`{name}`") for a in _args(c)]
        if isinstance(s, ast.Return) and _route(fn, ctx.config["route_methods"]) is not None:
            out.append((s.value, "the route's response"))
        return out

    def certainty_of(self, t: Taint) -> str:
        return SUSPECT if t.hops >= self.SUSPECT_HOPS else SURE


class ErrorLeak(TaintRule):
    """WHAT:       S8 (see module docstring).
    WHY:          spec S8: stack traces and exception texts show paths, versions and internals to an attacker.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S8"
    standard = "CWE-209 (Generation of Error Message Containing Sensitive Information)"
    asvs = ("v5.0.0-16.5.1",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    algorithm = "taint (worklist): exception text / traceback → HTTP response (route return, HTTPException, Response)"
    title = "errors shown to users carry no exception text or stack trace"
    harm = "the user sees internal details (paths, queries, versions) that help an attack."
    fix_text = "Log the exception (log.exception) and return a fixed message with an error id."

    def source(self, expr: ast.AST, fn: ast.AST, ctx: Context) -> Optional[Taint]:
        if call_name(expr) in TRACEBACK_CALLS:
            return Taint(expr.lineno, f"`{call_name(expr)}()`", (), 0)
        bound = {h.name for h in ast.walk(fn) if isinstance(h, ast.ExceptHandler) and h.name}
        if isinstance(expr, ast.Name) and expr.id in bound:
            return Taint(expr.lineno, f"exception `{expr.id}`", (), 0)
        return None

    def sinks(self, s: ast.stmt, fn: ast.AST, ctx: Context) -> List[tuple]:
        out = [(a, f"`{call_name(c)}`") for c in _calls_in(s) if call_name(c) in RESPONSE_CALLS for a in _args(c)]
        if isinstance(s, ast.Return) and s.value is not None:
            route = _route(fn, ctx.config["route_methods"]) is not None
            out.append((s.value, "the route's response" if route else "a returned value"))
        return out

    def report(self, f: ChangedFile, s: ast.stmt, t: Taint, label: str) -> Finding:
        finding = super().report(f, s, t, label)
        if label == "a returned value":  # a plain function's return may never reach the user
            return Finding(**{**finding.__dict__, "certainty": SUSPECT})
        return finding


class HtmlInject(ChangeRule):
    """WHAT:       S7 (see module docstring).
    WHY:          spec S7: a value written as HTML runs any script it contains (XSS).
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S7"
    standard = "CWE-79 (Cross-site Scripting)"
    asvs = ("v5.0.0-1.2.1",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    severity = BLOCK
    certainty = SUSPECT
    algorithm = "line pattern: innerHTML / outerHTML / insertAdjacentHTML with a non-literal value and no escape call"
    title = "values written as HTML go through an escape function"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        esc = ctx.config["html_escape_funcs"]
        for d in ctx.diff_files:
            skip = any(fnmatch.fnmatch(d.path, g) for g in ctx.config["exclude"])  # vendor bundles (found 01/12/2026)
            if skip or d.status == "deleted" or Path(d.path).suffix.lower() not in JS_EXT:
                continue
            out += [self._hit(d.path, line, text, esc) for line, text in sorted(d.added.items())
                    if _unescaped_html(text, esc)]
        return out

    def _hit(self, path: str, line: int, text: str, esc: List[str]) -> Finding:
        """WHAT:       the S7 finding for one added line.
        WHY:          keeps detect_change() under the complexity limit (spec C7).
        RUNS WHEN:    detect_change(), per matching line.
        PARAMS:       path: file; line: 1-based line; text: the line; esc: configured escape functions.
        RETURNS:      the finding.
        TEST:         tests/test_review_rules_phase2.py::test_s7_innerhtml_with_value_is_suspect
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return self.make(path, line, [Evidence(1, path, line, text.strip(), "SINK")],
                         "A value is written as HTML without an escape function: text from a user that contains "
                         "<script> or an onerror= attribute runs in the page.",
                         f"Wrap the value in an escape function ({', '.join(esc[:2])}) or set textContent instead "
                         "of innerHTML.", "name = '<img src=x onerror=alert(1)>'")


def _unescaped_html(text: str, esc: List[str]) -> bool:
    """WHAT:       True when a JS line writes a non-literal value as HTML without any escape function name in it.
    WHY:          spec A3b S7 line pattern (JS has no syntax tree here, so the rule is SUSPECT).
    RUNS WHEN:    HtmlInject.detect_change(), per added line.
    PARAMS:       text: the line; esc: escape function names.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase2.py::test_s7_innerhtml_with_value_is_suspect
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    m = JS_HTML_SINK.search(text)
    if not m:
        return False
    val = m.group("val") or m.group("adj") or ""
    dynamic = "${" in val or "+" in val or bool(re.match(r"\s*[A-Za-z_$]", val))
    return dynamic and not any(e in val for e in esc)


RULES = [SqlBuilt, PathFromUser, SecretLeak, ErrorLeak]
CHANGE_RULES = [HtmlInject]
