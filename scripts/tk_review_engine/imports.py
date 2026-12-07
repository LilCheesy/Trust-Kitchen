"""Import resolver: which module a local name stands for, so a call is judged by its real name.

WHAT:       import_table() reads every `import` / `from … import` of a module (top level, inside try / if, inside
            functions) into a list of (line, local name, full name). qualname() turns a call such as `y.load(x)` into
            `yaml.load` using the nearest import above the call; it returns "" when the name cannot be resolved.
WHY:        Code standard spec STD-002 G1: security rules S11-S22 match dangerous APIs by full name. Without this,
            `import yaml as y; y.load(x)` would escape them, and a local function called `load` would be blamed.
RUNS WHEN:  Rules of rules_sec2.py, once per changed Python file.
AFFECTS:    Nothing on disk.
CAUTION:    Static only: calls through variables (`f = yaml.load; f(x)`), getattr() or __import__() resolve to "" and
            the rules stay quiet (spec A0: never guess). Relative imports keep their dots (`.utils.load`).
CHANGED:    2026-12-07 · LilCheesy · code standard phase 4 · new
"""
from __future__ import annotations

import ast
from typing import List, Optional, Tuple

ImportTable = List[Tuple[int, str, str]]  # (line, local name, full dotted name), in line order


def import_table(tree: ast.AST) -> ImportTable:
    """WHAT:       every import binding of the module, sorted by line.
    WHY:          qualname() needs the nearest binding above a call (spec EC-02).
    RUNS WHEN:    once per file, before the rules look at calls.
    PARAMS:       tree: parsed module.
    RETURNS:      list of (line, local name, full name); `import a.b` binds `a.b` to itself and `a` to `a`.
    TEST:         tests/test_review_rules_phase4_security.py::test_imports_resolve_aliases
    CHANGED:      2026-12-07 · LilCheesy · code standard phase 4 · new"""
    out: ImportTable = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            out += [(node.lineno, local, full) for local, full in _bindings(node)]
    return sorted(out)


def _bindings(node: ast.AST) -> List[Tuple[str, str]]:
    """WHAT:       (local name, full name) pairs one import statement binds.
    WHY:          keeps import_table() under the complexity limit (spec C7).
    RUNS WHEN:    import_table(), per import statement.
    PARAMS:       node: ast.Import or ast.ImportFrom.
    RETURNS:      pairs; `from x import *` binds nothing we can name.
    TEST:         tests/test_review_rules_phase4_security.py::test_imports_resolve_aliases
    CHANGED:      2026-12-07 · LilCheesy · code standard phase 4 · new"""
    if isinstance(node, ast.Import):
        out: List[Tuple[str, str]] = []
        for a in node.names:
            head = a.name.split(".")[0]
            out += [(a.asname, a.name)] if a.asname else [(a.name, a.name), (head, head)]
        return out
    base = "." * node.level + (node.module or "")
    return [(a.asname or a.name, f"{base}.{a.name}" if base else a.name) for a in node.names if a.name != "*"]


def _dotted(node: ast.AST) -> Optional[str]:
    """WHAT:       `a.b.c` for a chain of attributes ending in a plain name, else None.
    WHY:          only static names can be resolved.
    RUNS WHEN:    qualname().
    PARAMS:       node: the call's func.
    RETURNS:      dotted text or None.
    TEST:         tests/test_review_rules_phase4_security.py::test_imports_unknown_call_returns_empty
    CHANGED:      2026-12-07 · LilCheesy · code standard phase 4 · new"""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def qualname(call: ast.Call, table: ImportTable, line: Optional[int] = None) -> str:
    """WHAT:       the full dotted name a call refers to, or "".
    WHY:          rules match dangerous APIs by full name (spec STD-002 "Bộ giải import").
    RUNS WHEN:    every call a phase 4 rule looks at.
    PARAMS:       call: the call node; table: import_table() of its module; line: where the call is (default: the
                  call's own line) — the nearest import at or above it wins.
    RETURNS:      e.g. "yaml.load"; "" when the head name is not imported (local function, variable, builtin).
    TEST:         tests/test_review_rules_phase4_security.py::test_imports_nearest_import_above_wins
    CHANGED:      2026-12-07 · LilCheesy · code standard phase 4 · new"""
    text = _dotted(call.func)
    if not text:
        return ""
    best, longest = "", -1
    for ln, local, full in table:  # sorted by line: for equal matches the later (nearer) import wins
        if line is not None and ln >= line:
            continue
        if (text == local or text.startswith(local + ".")) and len(local) >= longest:
            longest, best = len(local), full + text[len(local):]
    return best


def builtin_name(call: ast.Call) -> str:
    """WHAT:       the name of a call to a plain builtin-looking name (`eval`, `exec`), else "".
    WHY:          builtins have no import; S12 matches them by bare name when no import shadows them.
    RUNS WHEN:    S12.
    PARAMS:       call: call node.
    RETURNS:      name or "".
    TEST:         tests/test_review_rules_phase4_security.py::test_s12_exec_of_variable_warns
    CHANGED:      2026-12-07 · LilCheesy · code standard phase 4 · new"""
    return call.func.id if isinstance(call.func, ast.Name) else ""
