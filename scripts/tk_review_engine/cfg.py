"""Control-flow graph of one Python function at statement level, and its dominator sets.

WHAT:       build_cfg(fn) turns a function body into nodes (one per simple statement, one per branch / loop header)
            and edges for if / else, loops, try / except / finally, with, return and raise. dominators(g) computes,
            for every node, the set of nodes every path from the entry must pass through.
WHY:        Code standard spec A2 (CFG, dominators) and rule S1: "the permission check must dominate every write or
            return" is exactly a dominator question, answered by an algorithm instead of an opinion.
RUNS WHEN:  rules_sec.RouteAuth, once per new route handler.
AFFECTS:    Nothing on disk.
CAUTION:    Statement level, not expression level: a statement that both checks and writes counts as checked
            before it writes (Python evaluates arguments first). except handlers are reachable from the try entry
            and from every statement of the try body (any statement may raise). Iterative dominators, O(n^2) per
            function — handlers are small.
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

ENTRY, EXIT = 0, -1


@dataclass
class Graph:
    """WHAT:       nodes (id → statement or None for entry / exit) and successor sets.
    WHY:          the shape every analysis here reads; ids are stable in source order.
    RUNS WHEN:    built by build_cfg().
    PARAMS:       stmt: node id → ast statement (None for ENTRY / EXIT); succ: node id → successor ids.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    stmt: Dict[int, Optional[ast.stmt]] = field(default_factory=dict)
    succ: Dict[int, Set[int]] = field(default_factory=dict)

    @property
    def nodes(self) -> List[int]:
        """WHAT:       every node id, entry first.
        WHY:          analyses iterate in a fixed order (same input → same output).
        RUNS WHEN:    dominators(), tests.
        RETURNS:      sorted node ids with ENTRY first and EXIT last.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        inner = sorted(n for n in self.stmt if n not in (ENTRY, EXIT))
        return [ENTRY] + inner + [EXIT]

    def edge(self, a: int, b: int) -> None:
        """WHAT:       adds the edge a → b.
        WHY:          one place to keep succ sets consistent.
        RUNS WHEN:    while building.
        PARAMS:       a: from node; b: to node.
        AFFECTS:      self.succ.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        self.succ.setdefault(a, set()).add(b)

    def preds(self) -> Dict[int, Set[int]]:
        """WHAT:       predecessor sets, derived from succ.
        WHY:          the dominator equation reads predecessors.
        RUNS WHEN:    dominators().
        RETURNS:      node id → set of predecessor ids.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        out: Dict[int, Set[int]] = {n: set() for n in self.nodes}
        for a, bs in self.succ.items():
            for b in bs:
                out.setdefault(b, set()).add(a)
        return out

    def path_avoiding(self, target: int, avoid: Set[int]) -> Optional[List[int]]:
        """WHAT:       one shortest path ENTRY → target that never enters a node of `avoid` (breadth-first search).
        WHY:          rule S1 prints the concrete path that skips the permission check (spec A6 counterexample).
        RUNS WHEN:    rules_sec.RouteAuth when a sink is not dominated.
        PARAMS:       target: node to reach; avoid: nodes the path must not pass through.
        RETURNS:      node ids from ENTRY to target, or None when every path passes through `avoid`.
        TEST:         tests/test_review_rules_phase1.py::test_s1_route_trusting_header_blocks_with_path
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        if ENTRY in avoid:
            return None
        prev: Dict[int, int] = {ENTRY: ENTRY}
        queue = [ENTRY]
        while queue:
            n = queue.pop(0)
            if n == target:
                path = [n]
                while path[-1] != ENTRY:
                    path.append(prev[path[-1]])
                return path[::-1]
            for m in sorted(self.succ.get(n, ())):
                if m not in prev and m not in avoid:
                    prev[m] = n
                    queue.append(m)
        return None

    def reachable_without(self, target: int, removed: int) -> bool:
        """WHAT:       True when target is reachable from ENTRY with node `removed` taken out.
        WHY:          the brute-force definition of dominance; tests compare dominators() against it.
        RUNS WHEN:    tests.
        PARAMS:       target: node to reach; removed: node taken out.
        RETURNS:      bool.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        return self.path_avoiding(target, {removed}) is not None


class _Builder:
    """WHAT:       recursive builder: each statement list returns (first node, nodes that fall through).
    WHY:          keeps every compound statement in its own small method (complexity limit C7).
    RUNS WHEN:    build_cfg().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""

    def __init__(self) -> None:
        """WHAT:       an empty graph holding only ENTRY and EXIT, no open loops, one try level.
        WHY:          the builder state every statement handler extends (spec A2 CFG).
        RUNS WHEN:    build_cfg(), once per function.
        AFFECTS:      self.g, self.next_id, self.loops, self.raise_to.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        self.g = Graph()
        self.g.stmt[ENTRY] = None
        self.g.stmt[EXIT] = None
        self.next_id = 1
        self.loops: List[Tuple[int, List[int]]] = []  # (header, break sources)
        self.raise_to: List[List[int]] = [[]]          # innermost try: nodes that may raise

    def node(self, s: ast.stmt) -> int:
        """WHAT:       a new node for statement s.
        WHY:          ids follow source order, so reports are stable.
        RUNS WHEN:    every statement.
        PARAMS:       s: the statement.
        RETURNS:      the node id.
        AFFECTS:      self.g, self.raise_to.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        n = self.next_id
        self.next_id += 1
        self.g.stmt[n] = s
        self.raise_to[-1].append(n)
        return n

    def block(self, body: List[ast.stmt], preds: List[int]) -> List[int]:
        """WHAT:       links a statement list after `preds`; returns the nodes that fall through to what follows.
        WHY:          the core of the builder.
        RUNS WHEN:    function body and every nested body.
        PARAMS:       body: statements; preds: nodes flowing into the first statement.
        RETURNS:      fall-through nodes (empty when every path returns, raises, breaks or continues).
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        for s in body:
            if not preds:
                break  # dead code after return / raise
            preds = self.stmt(s, preds)
        return preds

    def stmt(self, s: ast.stmt, preds: List[int]) -> List[int]:
        """WHAT:       one statement: dispatches compound statements, links simple ones.
        WHY:          one branch per statement kind.
        RUNS WHEN:    block().
        PARAMS:       s: statement; preds: incoming nodes.
        RETURNS:      fall-through nodes.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        handler = {ast.If: self.if_, ast.For: self.loop, ast.AsyncFor: self.loop, ast.While: self.loop,
                   ast.Try: self.try_, ast.With: self.with_, ast.AsyncWith: self.with_}.get(type(s))
        if handler is not None:
            return handler(s, preds)
        n = self.link(s, preds)
        if isinstance(s, (ast.Return, ast.Raise)):
            self.g.edge(n, EXIT)
            return []
        if isinstance(s, ast.Break) and self.loops:
            self.loops[-1][1].append(n)
            return []
        if isinstance(s, ast.Continue) and self.loops:
            self.g.edge(n, self.loops[-1][0])
            return []
        return [n]

    def link(self, s: ast.stmt, preds: List[int]) -> int:
        """WHAT:       new node for s with an edge from every pred.
        WHY:          shared by every statement kind.
        RUNS WHEN:    stmt() and compound handlers.
        PARAMS:       s: statement; preds: incoming nodes.
        RETURNS:      the new node.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        n = self.node(s)
        for p in preds:
            self.g.edge(p, n)
        return n

    def if_(self, s: ast.If, preds: List[int]) -> List[int]:
        """WHAT:       test node, then body and orelse branches; both fall through.
        WHY:          the branch that skips a check is what S1 must see.
        RUNS WHEN:    stmt() on ast.If.
        PARAMS:       s: the if; preds: incoming nodes.
        RETURNS:      fall-through nodes of both branches (the test itself when a branch is empty).
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        t = self.link(s, preds)
        then = self.block(s.body, [t])
        other = self.block(s.orelse, [t]) if s.orelse else [t]
        return then + other

    def loop(self, s: ast.stmt, preds: List[int]) -> List[int]:
        """WHAT:       header node; body loops back to it; exits through the header (no iteration) or a break.
        WHY:          a loop body may run zero times — a check inside a loop does not dominate code after it.
        RUNS WHEN:    stmt() on for / while.
        PARAMS:       s: the loop; preds: incoming nodes.
        RETURNS:      fall-through nodes.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        h = self.link(s, preds)
        self.loops.append((h, []))
        for end in self.block(s.body, [h]):
            self.g.edge(end, h)
        _, breaks = self.loops.pop()
        tail = self.block(getattr(s, "orelse", []) or [], [h]) if getattr(s, "orelse", None) else [h]
        return tail + breaks

    def with_(self, s: ast.stmt, preds: List[int]) -> List[int]:
        """WHAT:       header node, then the body.
        WHY:          `with` runs its body exactly once.
        RUNS WHEN:    stmt() on with.
        PARAMS:       s: the with; preds: incoming nodes.
        RETURNS:      fall-through nodes.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        return self.block(s.body, [self.link(s, preds)])

    def try_(self, s: ast.Try, preds: List[int]) -> List[int]:
        """WHAT:       try body; every handler reachable from the try node and every body node; orelse after the
                      body; finally after everything.
        WHY:          an exception can jump from any statement of the body to a handler.
        RUNS WHEN:    stmt() on try.
        PARAMS:       s: the try; preds: incoming nodes.
        RETURNS:      fall-through nodes.
        TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        t = self.link(s, preds)
        self.raise_to.append([t])
        body_end = self.block(s.body, [t])
        may_raise = self.raise_to.pop()
        self.raise_to[-1].extend(may_raise)
        ends = self.block(s.orelse, body_end) if s.orelse else body_end
        for h in s.handlers:
            ends = ends + self.block(h.body, list(may_raise))
        return self.block(s.finalbody, ends) if s.finalbody else ends


def build_cfg(fn: ast.AST) -> Graph:
    """WHAT:       the statement-level control-flow graph of a function body.
    WHY:          spec A2 CFG.
    RUNS WHEN:    rules_sec.RouteAuth, tests.
    PARAMS:       fn: an ast.FunctionDef / AsyncFunctionDef.
    RETURNS:      the graph; fall-through ends are linked to EXIT.
    TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    b = _Builder()
    for end in b.block(list(getattr(fn, "body", [])), [ENTRY]):
        b.g.edge(end, EXIT)
    return b.g


def dominators(g: Graph) -> Dict[int, Set[int]]:
    """WHAT:       dom(n) for every node: the iterative data-flow solution dom(ENTRY) = {ENTRY},
                  dom(n) = {n} ∪ ⋂ dom(p) over predecessors p.
    WHY:          spec A2 — S1 asks whether a check node is in dom(sink).
    RUNS WHEN:    rules_sec.RouteAuth, tests.
    PARAMS:       g: the graph.
    RETURNS:      node id → set of dominator ids (unreachable nodes get every node, the usual convention).
    TEST:         tests/test_review_rules_phase1.py::test_cfg_dominators_against_brute_force
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    nodes = g.nodes
    preds = g.preds()
    every = set(nodes)
    dom: Dict[int, Set[int]] = {n: set(every) for n in nodes}
    dom[ENTRY] = {ENTRY}
    changed = True
    while changed:
        changed = False
        for n in nodes:
            if n == ENTRY:
                continue
            ps = [dom[p] for p in preds.get(n, ())]
            new = ({n} | set.intersection(*ps)) if ps else set(every)
            if new != dom[n]:
                dom[n] = new
                changed = True
    return dom
