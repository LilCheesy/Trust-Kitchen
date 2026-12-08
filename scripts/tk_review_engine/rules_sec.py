"""Security rule S1: a new route must pass a permission check before it writes or returns data.

WHAT:       Finds web route handlers (decorators like @router.get("/path")) that this change adds, builds each
            handler's control-flow graph and checks with dominators that a call to a permission-check function
            (config `auth_calls`) stands before every sink (a write call from config `s1_sinks`, or a return of
            data). A route protected by Depends(<check>) on the handler, on its decorator or on its router passes.
WHY:        Code standard spec S1 + A3b: "already seen" defect — an API that trusted a tenant header with no
            permission check. A dominator question has an exact answer; the report prints the path that skips the
            check.
RUNS WHEN:  engine.review(), per changed Python file that is not a test.
AFFECTS:    Nothing on disk.
CAUTION:    Only routes whose decorator or def line is added by the change are judged (spec "route MỚI").
            Helper functions of the same file count as checks when they call a check within 2 levels; deeper or
            imported helpers do not count. Public routes are listed in config `public_routes` (glob on the path).
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import ast
import fnmatch
from typing import Dict, List, Optional, Set

from .cfg import ENTRY, build_cfg, dominators
from .core import BLOCK, SURE, ChangedFile, Context, Evidence, Finding, RuleBase

HELPER_DEPTH = 2  # spec A3b S1: a check reached through more helper levels is not counted


def _name(call: ast.AST) -> str:
    """WHAT:       called name of a Call (`f` for f(), `obj.f` → `f`), "" otherwise.
    WHY:          checks and sinks are matched by name.
    RUNS WHEN:    every helper here.
    PARAMS:       call: an ast node.
    RETURNS:      the name.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    if not isinstance(call, ast.Call):
        return ""
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def _calls(node: ast.AST) -> Set[str]:
    """WHAT:       names of every call inside node (nested functions excluded).
    WHY:          a statement is a check / sink when it contains such a call.
    RUNS WHEN:    node classification.
    PARAMS:       node: statement or expression.
    RETURNS:      set of called names.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    return {_name(n) for n in ast.walk(node) if isinstance(n, ast.Call)} - {""}


def _route(fn: ast.AST, methods: List[str]) -> Optional[ast.Call]:
    """WHAT:       the route decorator of a function (`@x.get("/p")`, `@x.api_route("/p")`), or None.
    WHY:          only route handlers are judged.
    RUNS WHEN:    RouteAuth.detect().
    PARAMS:       fn: function node; methods: decorator attribute names that declare a route.
    RETURNS:      the decorator call or None.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    for d in getattr(fn, "decorator_list", []):
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in methods:
            return d
    return None


def _depends_on_check(nodes: List[ast.AST], checks: Set[str]) -> bool:
    """WHAT:       True when one of the nodes holds Depends(<check>) or Depends(<check>(...)).
    WHY:          a dependency runs before the handler body: it dominates everything.
    RUNS WHEN:    RouteAuth for handler defaults, decorator keywords and router construction.
    PARAMS:       nodes: ast nodes to search; checks: permission-check names.
    RETURNS:      bool.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    for root in nodes:
        for n in ast.walk(root):
            if _name(n) == "Depends" and n.args:
                inner = n.args[0]
                if getattr(inner, "id", None) in checks or getattr(inner, "attr", None) in checks or _name(inner) in checks:
                    return True
    return False


class RouteAuth(RuleBase):
    """WHAT:       rule S1 (see module docstring).
    WHY:          spec S1, AC-16.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S1"
    standard = "CWE-862 (Missing Authorization)"
    asvs = ("v5.0.0-8.2.1",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    severity = BLOCK
    certainty = SURE
    algorithm = "control-flow graph + dominator: a permission check must dominate every sink"
    title = "a new route passes a permission check before it writes or returns data"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and not f.is_test and f.tree is not None

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        cfg = ctx.config
        checks = set(cfg["auth_calls"]) | self._local_checks(f.tree, set(cfg["auth_calls"]))
        guarded = self._guarded_routers(f.tree, checks)
        out: List[Finding] = []
        for fn in ast.walk(f.tree):
            dec = _route(fn, cfg["route_methods"]) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
            if dec is not None and {dec.lineno, fn.lineno} & set(f.added) and \
                    not self._exempt(fn, dec, checks, guarded, cfg):
                out += self._judge(f, fn, dec, self._path(dec), checks, cfg)
        return out

    @staticmethod
    def _path(dec: ast.Call) -> str:
        """WHAT:       the route path written in the decorator, "?" when it is not a string literal.
        WHY:          the report and public_routes match on the path.
        RUNS WHEN:    detect(), _exempt().
        PARAMS:       dec: the route decorator call.
        RETURNS:      the path.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        return str(dec.args[0].value) if dec.args and isinstance(dec.args[0], ast.Constant) else "?"

    def _exempt(self, fn: ast.AST, dec: ast.Call, checks: Set[str], guarded: Set[str], cfg: dict) -> bool:
        """WHAT:       True for a public route, or one guarded by Depends(<check>) on the handler, decorator or router.
        WHY:          a dependency runs before the body, so nothing is left for the graph to prove.
        RUNS WHEN:    detect(), per new route.
        PARAMS:       fn: handler; dec: route decorator; checks: check names; guarded: guarded router names;
                      cfg: config (public_routes).
        RETURNS:      bool.
        TEST:         tests/test_review_rules_phase1.py::test_s1_public_route_allowed_by_config
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        if any(fnmatch.fnmatch(self._path(dec), g) for g in cfg["public_routes"]):
            return True
        defaults = list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]
        owner = getattr(dec.func.value, "id", "")
        return owner in guarded or _depends_on_check(defaults + [k.value for k in dec.keywords], checks)

    def _local_checks(self, tree: ast.AST, checks: Set[str]) -> Set[str]:
        """WHAT:       names of functions of this file that call a permission check within HELPER_DEPTH levels.
        WHY:          a handler that calls `self_check(request)` which calls `require_permission` is checked.
        RUNS WHEN:    detect().
        PARAMS:       tree: module tree; checks: configured check names.
        RETURNS:      helper names that count as checks.
        TEST:         tests/test_review_rules_phase1.py::test_s1_quiet_with_depends_or_direct_check
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        bodies: Dict[str, Set[str]] = {n.name: _calls(n) for n in ast.walk(tree)
                                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        found: Set[str] = set()
        for _ in range(HELPER_DEPTH):
            found |= {name for name, called in bodies.items() if called & (checks | found)}
        return found

    def _guarded_routers(self, tree: ast.AST, checks: Set[str]) -> Set[str]:
        """WHAT:       names bound to APIRouter(...) / FastAPI(...) built with dependencies=[Depends(<check>)].
        WHY:          a router-level dependency guards every route of that router.
        RUNS WHEN:    detect().
        PARAMS:       tree: module tree; checks: check names.
        RETURNS:      router variable names.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        out: Set[str] = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and \
                    _depends_on_check([k.value for k in n.value.keywords if k.arg == "dependencies"], checks):
                out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        return out

    def _judge(self, f: ChangedFile, fn: ast.AST, dec: ast.Call, path: str, checks: Set[str],
               cfg: dict) -> List[Finding]:
        """WHAT:       builds the handler's graph; the first sink not dominated by a check becomes a finding with the
                      path that avoids every check.
        WHY:          spec A3b S1 algorithm and A6 counterexample.
        RUNS WHEN:    detect(), per unguarded new route.
        PARAMS:       f: file; fn: handler; dec: route decorator; path: route path; checks: check names;
                      cfg: config (s1_sinks).
        RETURNS:      zero or one finding.
        TEST:         tests/test_review_rules_phase1.py::test_s1_branch_that_skips_the_check_is_caught
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        g = build_cfg(fn)
        dom = dominators(g)
        guards = {n for n, s in g.stmt.items() if s is not None and _calls(s) & checks}
        sinks = [n for n, s in sorted(g.stmt.items()) if s is not None and self._is_sink(s, set(cfg["s1_sinks"]))]
        for sink in sinks:
            if dom[sink] & guards:
                continue
            route = g.path_avoiding(sink, guards) or [ENTRY, sink]
            lines = [fn.lineno] + [g.stmt[n].lineno for n in route if n != ENTRY]
            method = dec.func.attr.upper()
            steps = [Evidence(1, f.path, dec.lineno, self._code(f, dec.lineno), "SOURCE")]
            steps += [Evidence(i, f.path, ln, self._code(f, ln), "PASS_THROUGH") for i, ln in enumerate(lines[1:-1], 2)]
            steps.append(Evidence(len(steps) + 1, f.path, lines[-1], self._code(f, lines[-1]), "SINK"))
            why = (f"Route `{method} {path}` (line {dec.lineno}) reaches `{self._code(f, lines[-1])}` (line {lines[-1]}) "
                   f"by path {' → '.join(map(str, lines))} without calling any permission check "
                   f"({', '.join(sorted(cfg['auth_calls'])[:4])}…): a caller with only a header or a login reads or "
                   f"writes data it may not be allowed to.")
            fix = ("Call the permission check before the first write / return on every path, or declare it as "
                   "Depends(<check>) on the route or router; list a route that must be public in public_routes.")
            return [self.make(f.path, dec.lineno, steps, why, fix)]
        return []

    @staticmethod
    def _is_sink(s: ast.stmt, sinks: Set[str]) -> bool:
        """WHAT:       True for a statement that writes (a configured sink call) or returns data.
        WHY:          spec A3b S1 — "nút ghi DB / trả dữ liệu".
        RUNS WHEN:    _judge().
        PARAMS:       s: statement; sinks: sink call names.
        RETURNS:      bool.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        if isinstance(s, ast.Return):
            return s.value is not None and not isinstance(s.value, ast.Constant)
        simple = not isinstance(s, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith))
        return simple and bool(_calls(s) & sinks)

    @staticmethod
    def _code(f: ChangedFile, line: int) -> str:
        """WHAT:       the stripped source text of a line ("" when out of range).
        WHY:          spec A6 — evidence quotes the exact line a reader will open.
        RUNS WHEN:    _judge().
        PARAMS:       f: file; line: 1-based line.
        RETURNS:      the text.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        return f.lines[line - 1].strip() if 0 < line <= len(f.lines) else ""


RULES = [RouteAuth]
