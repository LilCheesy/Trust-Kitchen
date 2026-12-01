"""Taint analysis: which variables may carry a value from a source (user input, a secret, an exception text) at each
statement of one function.

WHAT:       TaintEngine runs a forward may-analysis over the statement-level control-flow graph (cfg.build_cfg): the
            state at a node maps a variable name to a Taint (where it came from, through which lines, after how many
            renames). Assignments propagate or kill, branch joins take the union, sanitizer calls clean, and the
            worklist repeats until nothing changes (fixed point). Rules then ask "is this sink argument tainted?".
WHY:        Code standard spec A2 TaintEngine (worklist to a fixed point) for rules S3, S5P, S6, S8 — a data-flow
            question answered by an algorithm, with the source → sink chain printed as evidence.
RUNS WHEN:  rules_taint.*, once per changed function and rule.
AFFECTS:    Nothing on disk.
CAUTION:    Intraprocedural and name-based: attributes and container items are tracked through the variable that
            holds them, calls return tainted data when an argument is tainted (unless the callee is a sanitizer).
            Comparisons and boolean tests produce clean values (`bool(token)` leaks nothing). A prefix check on a
            path (`is_relative_to`, `relative_to`, `startswith`, `commonpath`) cleans the checked variable on both
            branches — an approximation that trusts the check to raise or return on failure.
CHANGED:    2026-12-01 · LilCheesy · code standard phase 2 · new
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple

from .cfg import ENTRY, Graph, build_cfg

State = Dict[str, "Taint"]
PATH_CHECKS = ("is_relative_to", "relative_to", "startswith", "commonpath")
MAX_ROUNDS = 50  # safety stop; a statement graph of a function reaches its fixed point in a few rounds


@dataclass(frozen=True)
class Taint:
    """WHAT:       one fact: a variable may hold data from `origin`.
    WHY:          the evidence chain source → lines → sink comes straight from this record (spec A6).
    RUNS WHEN:    built by sources and by assignments in TaintEngine.
    PARAMS:       origin_line: line of the source; origin: what the source is ("param name", "str(e)" …);
                  via: lines of the assignments it went through; hops: how many renames.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    origin_line: int
    origin: str
    via: Tuple[int, ...]
    hops: int

    def moved(self, line: int) -> "Taint":
        """WHAT:       the same fact after one more assignment at `line`.
        WHY:          renames are counted (spec A3b S6: SUSPECT after 2 renames).
        RUNS WHEN:    TaintEngine._assign().
        PARAMS:       line: the assignment line.
        RETURNS:      the new fact.
        TEST:         tests/test_review_rules_phase2.py::test_taint_records_the_chain
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        return Taint(self.origin_line, self.origin, self.via + (line,), self.hops + 1)


def _join(states: List[State]) -> State:
    """WHAT:       union of states; for a variable tainted in several, the fact with the fewest renames wins.
    WHY:          may-analysis: tainted on one path is enough to warn.
    RUNS WHEN:    TaintEngine.run(), at every node.
    PARAMS:       states: out-states of the predecessors.
    RETURNS:      the joined state.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    out: State = {}
    for st in states:
        for name, t in st.items():
            if name not in out or (t.hops, t.via) < (out[name].hops, out[name].via):
                out[name] = t
    return out


def _target_names(node: ast.AST) -> List[str]:
    """WHAT:       variable names bound by an assignment target (names, tuples, starred; not attributes).
    WHY:          `a, b = x` taints both a and b.
    RUNS WHEN:    TaintEngine._assign().
    PARAMS:       node: an assignment target.
    RETURNS:      the names.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    return [n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]


def call_name(node: ast.AST) -> str:
    """WHAT:       last name of a call (`f()` → f, `a.b.f()` → f), "" when not a call.
    WHY:          sources, sinks and sanitizers are configured by name.
    RUNS WHEN:    TaintEngine and rules_taint.
    PARAMS:       node: an ast node.
    RETURNS:      the name.
    TEST:         tests/test_review_rules_phase2.py::test_taint_sanitizer_and_loop_fixed_point
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    if not isinstance(node, ast.Call):
        return ""
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


class TaintEngine:
    """WHAT:       the worklist analysis for one function (see module docstring).
    WHY:          spec A2.
    RUNS WHEN:    rules_taint.
    PARAMS:       fn: function node; is_source: expression → Taint or None (rule-specific sources);
                  sanitizers: call names whose result is clean; seeds: taint at entry (e.g. route parameters).
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""

    def __init__(self, fn: ast.AST, is_source: Callable[[ast.AST], Optional[Taint]], sanitizers: Set[str],
                 seeds: State, opaque_calls: bool = False, pass_calls: Optional[Set[str]] = None) -> None:
        """WHAT:       builds the function's graph and keeps the rule's source / sanitizer definitions.
        WHY:          one engine instance per (function, rule).
        RUNS WHEN:    rules_taint, before run().
        PARAMS:       fn: function node; is_source: expression → Taint or None; sanitizers: clean call names;
                      seeds: taint at entry; opaque_calls: True = a call's result is clean unless the call is a
                      pass-through call; pass_calls: names of pass-through calls (string conversions that keep data).
        AFFECTS:      self.graph, self.is_source, self.sanitizers, self.seeds, self.opaque_calls, self.pass_calls.
        TEST:         tests/test_review_rules_phase2.py::test_taint_propagates_kills_and_joins
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        self.graph: Graph = build_cfg(fn)
        self.is_source = is_source
        self.sanitizers = sanitizers
        self.seeds = dict(seeds)
        self.opaque_calls = opaque_calls
        self.pass_calls = set(pass_calls or ())

    def taint_of(self, expr: Optional[ast.AST], state: State) -> Optional[Taint]:
        """WHAT:       the taint an expression carries under `state`, or None when clean.
        WHY:          the single question both transfer and rules ask.
        RUNS WHEN:    transfer functions; rules at sinks.
        PARAMS:       expr: expression (None = clean); state: variable facts before the statement.
        RETURNS:      a Taint or None.
        TEST:         tests/test_review_rules_phase2.py::test_taint_sanitizer_and_loop_fixed_point
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        if expr is None or self._clean(expr):
            return None
        src = self.is_source(expr)
        if src is not None:
            return src
        if isinstance(expr, ast.Name):
            return state.get(expr.id)
        if isinstance(expr, ast.Call):
            return self._call_taint(expr, state)
        for child in ast.iter_child_nodes(expr):
            found = self.taint_of(child, state) if isinstance(child, ast.expr) else None
            if found is not None:
                return found
        return None

    def _call_taint(self, call: ast.Call, state: State) -> Optional[Taint]:
        """WHAT:       taint of a call's result: from its receiver or arguments — never from the called name itself;
                      with opaque calls on, only the pass-through calls (str, strip, format …) carry taint.
        WHY:          found on a real code base 01/12/2026: a method named `create_credential` was taken for a secret,
                      and passing a token INTO a permission check was taken for returning the token.
        RUNS WHEN:    taint_of() on a call.
        PARAMS:       call: the call; state: variable facts.
        RETURNS:      a Taint or None.
        TEST:         tests/test_review_rules_phase2.py::test_s6_function_names_and_opaque_calls_are_not_secrets
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        if self.opaque_calls and call_name(call) not in self.pass_calls:
            return None
        receiver = [call.func.value] if isinstance(call.func, ast.Attribute) else []
        for part in receiver + list(call.args) + [k.value for k in call.keywords]:
            found = self.taint_of(part, state)
            if found is not None:
                return found
        return None

    def _clean(self, expr: ast.AST) -> bool:
        """WHAT:       True for expressions whose value carries no data: comparisons, boolean tests, bool(), not x,
                      and calls of a sanitizer.
        WHY:          `bool(token)` or `token == x` reveal nothing of the secret; a sanitizer's output is safe by contract.
        RUNS WHEN:    taint_of().
        PARAMS:       expr: expression.
        RETURNS:      bool.
        TEST:         tests/test_review_rules_phase2.py::test_s6_masked_boolean_and_non_secret_names_quiet
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        if isinstance(expr, (ast.Compare, ast.BoolOp)) or call_name(expr) in self.sanitizers | {"bool"}:
            return True
        return isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not)

    def transfer(self, s: Optional[ast.stmt], state: State) -> State:
        """WHAT:       the state after statement s.
        WHY:          assignments, for-targets and with-targets bind names; path checks clean.
        RUNS WHEN:    run(), per node.
        PARAMS:       s: the statement (None for entry / exit); state: state before.
        RETURNS:      state after.
        TEST:         tests/test_review_rules_phase2.py::test_taint_propagates_kills_and_joins
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        out = dict(state)
        if isinstance(s, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            self._assign(s, out)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self._bind(s.target, self.taint_of(s.iter, state), s.lineno, out)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                self._bind(item.optional_vars, self.taint_of(item.context_expr, state), s.lineno, out)
        elif isinstance(s, ast.If):
            _drop_checked(s.test, out)
        return out

    def _assign(self, s: ast.stmt, out: State) -> None:
        """WHAT:       one assignment: targets take the value's taint (or lose theirs); `a += x` keeps a's taint.
        WHY:          the core propagate / kill step.
        RUNS WHEN:    transfer().
        PARAMS:       s: Assign / AnnAssign / AugAssign; out: state being built (changed in place).
        AFFECTS:      out.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        value = getattr(s, "value", None)
        t = self.taint_of(value, out)
        targets = s.targets if isinstance(s, ast.Assign) else [s.target]
        if isinstance(s, ast.AugAssign) and t is None:
            return
        for tg in targets:
            self._bind(tg, t, s.lineno, out)

    @staticmethod
    def _bind(target: Optional[ast.AST], t: Optional[Taint], line: int, out: State) -> None:
        """WHAT:       binds every name of target to t moved through `line`, or removes them when t is None.
        WHY:          shared by assignments, for and with.
        RUNS WHEN:    transfer(), _assign().
        PARAMS:       target: target node; t: taint or None; line: statement line; out: state (changed in place).
        AFFECTS:      out.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        for name in (_target_names(target) or [getattr(target, "id", "")]) if target is not None else []:
            if not name:
                continue
            if t is None:
                out.pop(name, None)
            else:
                out[name] = t.moved(line)

    def run(self) -> Dict[int, State]:
        """WHAT:       in-state of every node after the worklist reaches a fixed point.
        WHY:          spec A2 — "worklist to a fixed point".
        RUNS WHEN:    rules_taint, once per function and rule.
        RETURNS:      node id → state before that node's statement.
        TEST:         tests/test_review_rules_phase2.py::test_taint_sanitizer_and_loop_fixed_point
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
        g = self.graph
        preds = g.preds()
        out_state: Dict[int, State] = {ENTRY: dict(self.seeds)}
        in_state: Dict[int, State] = {ENTRY: {}}
        for _ in range(MAX_ROUNDS):
            changed = False
            for n in g.nodes[1:]:
                before = _join([out_state.get(p, {}) for p in sorted(preds.get(n, ()))])
                after = self.transfer(g.stmt.get(n), before)
                if before != in_state.get(n) or after != out_state.get(n):
                    in_state[n], out_state[n] = before, after
                    changed = True
            if not changed:
                break
        return in_state


def _drop_checked(test: ast.AST, out: State) -> None:
    """WHAT:       removes from `out` every variable that a path prefix check in `test` looks at.
    WHY:          `if not p.is_relative_to(base): raise` makes p safe after the if (approximation, see module CAUTION).
    RUNS WHEN:    TaintEngine.transfer() on if statements.
    PARAMS:       test: the if condition; out: state being built (changed in place).
    AFFECTS:      out.
    TEST:         tests/test_review_rules_phase2.py::test_s5p_quiet_after_prefix_check
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    for n in ast.walk(test):
        if call_name(n) in PATH_CHECKS and isinstance(n.func, ast.Attribute):
            for name in _target_names_load(n.func.value):
                out.pop(name, None)


def _target_names_load(node: ast.AST) -> List[str]:
    """WHAT:       variable names read inside node (the receiver of a path check: `path` in path.is_relative_to()).
    WHY:          the checked variable is cleaned.
    RUNS WHEN:    TaintEngine.transfer() on if statements.
    PARAMS:       node: expression.
    RETURNS:      the names.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 2 · new"""
    return [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]
