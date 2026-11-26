"""Python source analysis shared by the rules: code blocks, their comment blocks, what changed, complexity.

WHAT:       Indexes every function / class with its line interval and docstring, parses the labelled comment block
            (WHAT / WHY / PARAMS ...), maps added diff lines to the innermost changed block (interval tree), and
            computes McCabe cyclomatic complexity.
WHY:        Code standard spec A2 (SourceIndex, ChangeMap) — analyse once, every rule reads the same facts.
RUNS WHEN:  engine.review() for Python files; rules_doc and rules_code call these helpers.
AFFECTS:    Nothing on disk.
CAUTION:    Uses the standard `ast` module only (no new dependency). The block parser recognises labels at the
            start of a line followed by a colon; prose that starts a line with `WORD:` in capitals is read as a label.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Sequence

from .interval_tree import IntervalTree

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
DEF_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# McCabe decision points: each adds one independent path through the function.
BRANCH_TYPES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.Assert,
                ast.comprehension)


@dataclass
class DefInfo:
    """WHAT:       one function or class as the rules see it.
    WHY:          spec A2 — line interval + docstring + nesting are what every comment rule needs.
    RUNS WHEN:    built by index_defs().
    PARAMS:       node: the AST node; qualname: dotted name (Class.method); start: first line incl. decorators;
                  end: last line; doc: docstring or ""; doc_line: line of the docstring (or the def line);
                  nested: True inside another function; parent_class: name of the enclosing class or None.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    node: ast.AST
    qualname: str
    start: int
    end: int
    doc: str
    doc_line: int
    nested: bool
    parent_class: Optional[str]

    @property
    def name(self) -> str:
        """WHAT:       the bare name of the function or class.
        WHY:          rules compare names (test_*, private _x, inherited methods).
        RUNS WHEN:    rules_doc, rules_code.
        RETURNS:      the name.
        TEST:         tests/test_code_standard.py::test_only_changed_blocks_are_judged
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return getattr(self.node, "name", "")

    @property
    def is_function(self) -> bool:
        """WHAT:       True for def / async def, False for class.
        WHY:          classes need fewer fields than functions (no PARAMS / RETURNS / RAISES).
        RUNS WHEN:    rules_doc.
        RETURNS:      bool.
        TEST:         tests/test_code_standard.py::test_only_changed_blocks_are_judged
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return isinstance(self.node, FUNC_TYPES)


def index_defs(tree: ast.AST) -> List[DefInfo]:
    """WHAT:       every function and class in the module, in source order, with nesting facts.
    WHY:          spec A2 SourceIndex.
    RUNS WHEN:    changed_defs(), once per Python file.
    PARAMS:       tree: the parsed module.
    RETURNS:      list of DefInfo.
    TEST:         tests/test_code_standard.py::test_only_changed_blocks_are_judged
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    out: List[DefInfo] = []
    _walk_defs(tree, "", False, None, out)
    return out


def _walk_defs(node: ast.AST, prefix: str, in_func: bool, cls: Optional[str], out: List[DefInfo]) -> None:
    """WHAT:       depth-first walk that appends a DefInfo for every function / class under node.
    WHY:          index_defs() needs the dotted name, nesting and enclosing class of every block.
    RUNS WHEN:    index_defs(), recursively.
    PARAMS:       node: subtree root; prefix: dotted name of the enclosing blocks plus "."; in_func: True inside a
                  function; cls: name of the class whose body we are in directly, else None; out: list being filled.
    AFFECTS:      appends to out.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, DEF_TYPES):
            _walk_defs(child, prefix, in_func, cls, out)
            continue
        start = min([child.lineno] + [d.lineno for d in child.decorator_list])
        doc = ast.get_docstring(child, clean=False) or ""
        doc_line = child.body[0].lineno if doc else child.lineno
        q = f"{prefix}{child.name}"
        out.append(DefInfo(child, q, start, child.end_lineno or child.lineno, doc, doc_line, in_func, cls))
        is_cls = isinstance(child, ast.ClassDef)
        _walk_defs(child, q + ".", in_func or not is_cls, child.name if is_cls else None, out)


def own_params(d: DefInfo) -> List[ast.arg]:
    """WHAT:       the parameters a caller passes: every parameter, minus the first positional one of a method
                  (the instance or class), unless the method is a @staticmethod.
    WHY:          PARAMS (DOC-PARAMS) and types (C1) must not depend on the name `self` / `cls`; a plain function
                  may have a parameter called `cls`.
    RUNS WHEN:    rules_doc.DocParams, rules_code.TypeHints.
    PARAMS:       d: a function block.
    RETURNS:      list of ast.arg in signature order (*args / **kwargs included).
    TEST:         tests/test_code_standard.py::test_param_named_cls_in_plain_function_is_judged
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    a = d.node.args
    positional = a.posonlyargs + a.args
    static = any(ps_name(x) == "staticmethod" for x in d.node.decorator_list)
    if d.parent_class and positional and not static:
        positional = positional[1:]
    return positional + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x is not None]


def ps_name(node: ast.AST) -> str:
    """WHAT:       the bare name of a decorator / expression node (`staticmethod`, `x.setter` → `setter`), else "".
    WHY:          own_params() must recognise @staticmethod, written plain or as a dotted name.
    RUNS WHEN:    own_params().
    PARAMS:       node: a decorator expression.
    RETURNS:      the name or "".
    TEST:         tests/test_code_standard.py::test_param_named_cls_in_plain_function_is_judged
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else ""


def changed_defs(defs: List[DefInfo], added: Sequence[int], small_nested: int) -> List[DefInfo]:
    """WHAT:       the blocks that own at least one added line; a line belongs to the innermost block containing it,
                  except that a small nested function (≤ small_nested lines) passes its lines to its parent.
    WHY:          spec AC-02 + EC-07 — judge what changed, not the whole file; tiny inner helpers are exempt but
                  changing them still changes the function around them.
    RUNS WHEN:    rules_doc / rules_code, once per Python file.
    PARAMS:       defs: from index_defs(); added: added line numbers; small_nested: line limit for exempt helpers.
    RETURNS:      changed blocks in source order, each once.
    CAUTION:      Interval tree query per line: O(k log h + hits) for k added lines and h blocks.
    TEST:         tests/test_code_standard.py::test_only_changed_blocks_are_judged
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if not defs or not added:
        return []
    tree = IntervalTree([(d.start, d.end, i) for i, d in enumerate(defs)])
    owners = set()
    for line in added:
        hits = sorted((defs[i] for _, _, i in tree.query(line)), key=lambda d: d.end - d.start)
        owner = next((d for d in hits if not exempt_nested(d, small_nested)), None)
        if owner is not None:
            owners.add(owner.qualname)
    return [d for d in defs if d.qualname in owners]


def exempt_nested(d: DefInfo, small_nested: int) -> bool:
    """WHAT:       True for a nested function short enough to skip its own comment block.
    WHY:          spec EC-07 — nested functions ≤ 5 lines and lambdas need no block.
    RUNS WHEN:    changed_defs(), rules_doc.
    PARAMS:       d: the block; small_nested: line limit from config.
    RETURNS:      bool.
    TEST:         tests/test_code_standard.py::test_small_nested_helper_is_exempt_and_counts_for_parent
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return d.nested and d.is_function and (d.end - d.start + 1) <= small_nested


def parse_block(doc: str, labels: Dict[str, List[str]]) -> Dict[str, str]:
    """WHAT:       splits a comment block into its labelled fields: {"what": "...", "params": "...", ...}.
    WHY:          spec fields 1-11 — the machine reads the same labels people write.
    RUNS WHEN:    rules_doc, once per changed block.
    PARAMS:       doc: docstring text; labels: canonical key → accepted label words (English and Vietnamese).
    RETURNS:      canonical key → field text (continuation lines joined with newlines); missing keys absent.
    CAUTION:      A label counts only at the start of a line and in capitals, followed by ':'.
    TEST:         tests/test_code_standard.py::test_vietnamese_labels_are_accepted
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    by_word = {w: k for k, words in labels.items() for w in words}
    pattern = re.compile(r"^\s*(?P<label>" + "|".join(re.escape(w) for w in sorted(by_word, key=len, reverse=True))
                         + r")\s*:(?P<text>.*)$")
    fields: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for line in doc.splitlines():
        m = pattern.match(line)
        if m:
            current = by_word[m.group("label")]
            fields.setdefault(current, []).append(m.group("text").strip())
        elif current is not None:
            fields[current].append(line.strip())
    return {k: "\n".join(v).strip() for k, v in fields.items()}


def own_nodes(node: ast.AST) -> Iterator[ast.AST]:
    """WHAT:       every AST node inside a function body, without entering nested functions, classes or lambdas.
    WHY:          a `return` or `raise` in a nested helper belongs to the helper, not to this function.
    RUNS WHEN:    rules_doc (RETURNS / RAISES / AFFECTS / SECURITY), rules_code (complexity).
    PARAMS:       node: a function node.
    RETURNS:      iterator over nodes (depth first).
    TEST:         tests/test_code_standard.py::test_doc_rule_fires_with_evidence
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, DEF_TYPES + (ast.Lambda,)):
            stack.extend(ast.iter_child_nodes(n))


def mccabe(node: ast.AST) -> int:
    """WHAT:       cyclomatic complexity of one function: 1 + decision points (if, loops, except, ternary,
                  comprehension, assert, each extra operand of and / or, each match case).
    WHY:          spec C7 — complexity above the limit means more paths than tests usually cover.
    RUNS WHEN:    rules_code.C7.
    PARAMS:       node: a function node.
    RETURNS:      the complexity, ≥ 1.
    TEST:         tests/test_code_standard.py::test_code_rule_fires_with_evidence
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    score = 1
    for n in own_nodes(node):
        if isinstance(n, BRANCH_TYPES):
            score += 1
        elif isinstance(n, ast.BoolOp):
            score += len(n.values) - 1
        elif type(n).__name__ == "match_case":
            score += 1
    return score


def call_name(call: ast.Call) -> str:
    """WHAT:       dotted name of the called function: `subprocess.run`, `requests.get`, `print`, `x.write`.
    WHY:          many rules decide by what is called.
    RUNS WHEN:    rules_doc, rules_code.
    PARAMS:       call: the Call node.
    RETURNS:      the dotted name, or "" when the callee is not a plain name / attribute chain.
    TEST:         tests/test_code_standard.py::test_code_rule_fires_with_evidence
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    parts: List[str] = []
    f = call.func
    while isinstance(f, ast.Attribute):
        parts.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parts.append(f.id)
    elif parts:
        parts.append("?")
    return ".".join(reversed(parts))


def has_main_guard(tree: ast.AST) -> bool:
    """WHAT:       True when the module has `if __name__ == "__main__":` at top level.
    WHY:          spec C5 — print() is the interface of a command-line script, a debug leftover anywhere else.
    RUNS WHEN:    rules_code.C5.
    PARAMS:       tree: the module.
    RETURNS:      bool.
    TEST:         tests/test_code_standard.py::test_code_rule_quiet_on_good_code
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    for n in getattr(tree, "body", []):
        if isinstance(n, ast.If) and isinstance(n.test, ast.Compare) and isinstance(n.test.left, ast.Name):
            if n.test.left.id == "__name__":
                return True
    return False
