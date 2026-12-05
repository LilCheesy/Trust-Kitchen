"""Schema sets: which tables and columns each place declares (SQL text, ORM classes), which tables have row-level
security, and which tables a seed file fills.

WHAT:       columns_from_sql / columns_from_orm → {table: {column: line}}; rls_tables(sql) → {table: line};
            seeded_tables(sql) → {table: line}. Pure text / syntax-tree functions, no database.
WHY:        Code standard spec A2 SchemaSet and rules D1 (declared in every place), D3 (tenant tables under RLS),
            D4 (seed on every database): each is a set difference over these sets.
RUNS WHEN:  rules_data.SchemaEverywhere / TenantRls / SeedEverywhere, once per change.
AFFECTS:    Nothing on disk.
CAUTION:    SQL is read with regular expressions over CREATE TABLE / ALTER TABLE ADD COLUMN / ENABLE ROW LEVEL
            SECURITY / CREATE POLICY / INSERT INTO, also when the SQL sits inside a Python string. Table and
            column names are compared lower-case without quotes. ORM: SQLAlchemy classes with __tablename__ and
            Column(...) / mapped_column(...) attributes; a string first argument renames the column.
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterator, List, Optional, Tuple

Columns = Dict[str, Dict[str, int]]

CREATE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`\[]?(\w+)[\"`\]]?\s*\(", re.I)
ADD_COL = re.compile(r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?[\"`]?(\w+)[\"`]?\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"
                     r"[\"`]?(\w+)", re.I)
RLS = re.compile(r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?[\"`]?(\w+)[\"`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY"
                 r"|CREATE\s+POLICY\s+\w+\s+ON\s+[\"`]?(\w+)", re.I)
INSERT = re.compile(r"INSERT\s+(?:OR\s+\w+\s+)?INTO\s+[\"`]?(\w+)", re.I)
SQL_COMMENT = re.compile(r"--[^\n]*")
ARRAY_LOOP = re.compile(r"FOREACH\s+\w+\s+IN\s+ARRAY\s+ARRAY\s*\[(?P<names>.*?)\]\s*LOOP(?P<body>.*?)END\s+LOOP",
                        re.I | re.S)  # PL/pgSQL loop over table names (PR review 05/12/2026)
NOT_COLUMNS = ("primary", "foreign", "unique", "check", "constraint", "key", "index")
COLUMN_CALLS = ("Column", "mapped_column")


def _line_of(text: str, pos: int) -> int:
    """WHAT:       1-based line number of character offset pos.
    WHY:          spec A6 — every piece of evidence points at a real line a reader can open.
    RUNS WHEN:    every parser here.
    PARAMS:       text: the file; pos: character offset.
    RETURNS:      the line number.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    return text.count("\n", 0, pos) + 1


def _body_end(text: str, start: int) -> int:
    """WHAT:       index of the parenthesis that closes the one opened just before `start`.
    WHY:          column lists contain nested parentheses (types, defaults, CHECK).
    RUNS WHEN:    columns_from_sql().
    PARAMS:       text: the file; start: index just after the opening parenthesis.
    RETURNS:      index of the closing parenthesis (len(text) when unbalanced).
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    depth = 1
    for i in range(start, len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return i
    return len(text)


def _split_top(body: str) -> Iterator[Tuple[int, str]]:
    """WHAT:       splits a column list on commas that are not inside parentheses; yields (offset, piece).
    WHY:          `DECIMAL(10, 2)` must stay one column definition.
    RUNS WHEN:    columns_from_sql().
    PARAMS:       body: text between the parentheses of CREATE TABLE.
    RETURNS:      generator of (offset in body, definition text).
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    depth, start = 0, 0
    for i, ch in enumerate(body + ","):
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            yield start, body[start:i]
            start = i + 1


def _blank_comments(text: str) -> str:
    """WHAT:       the text with every `-- …` SQL comment replaced by spaces (same length, newlines kept).
    WHY:          a comment is not a column, and a "(" inside one must not move the end of a CREATE TABLE body; lengths
                  are kept so line numbers stay right (PR review 05/12/2026: `executions.chỉ` was reported as a column).
    RUNS WHEN:    columns_from_sql(), rls_tables().
    PARAMS:       text: SQL or Python holding SQL.
    RETURNS:      the masked text.
    TEST:         tests/test_review_rules_phase1.py::test_schema_set_ignores_sql_comments
    CHANGED:      2026-12-05 · LilCheesy · code standard PR review fixes · new"""
    return SQL_COMMENT.sub(lambda m: " " * len(m.group(0)), text)


def columns_from_sql(text: str) -> Columns:
    """WHAT:       {table: {column: line}} from CREATE TABLE bodies and ALTER TABLE … ADD COLUMN statements.
    WHY:          spec D1 — one side of the symmetric difference.
    RUNS WHEN:    rules_data, tests.
    PARAMS:       text: SQL, or Python holding SQL in strings.
    RETURNS:      the column map (table-level constraints are not columns).
    TEST:         tests/test_review_rules_phase1.py::test_schema_set_parses_sql_and_orm
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new
                  2026-12-05 · LilCheesy · code standard PR review fixes · edit: SQL comments ignored"""
    text = _blank_comments(text)
    out: Columns = {}
    for m in CREATE.finditer(text):
        table = m.group(1).lower()
        end = _body_end(text, m.end())
        cols = out.setdefault(table, {})
        for off, piece in _split_top(text[m.end():end]):
            words = piece.strip().strip('"`[]').split()
            if words and words[0].lower().strip('"`[]') not in NOT_COLUMNS:
                lead = len(piece) - len(piece.lstrip())
                cols[words[0].strip('"`[]').lower()] = _line_of(text, m.end() + off + lead)
    for m in ADD_COL.finditer(text):
        out.setdefault(m.group(1).lower(), {})[m.group(2).lower()] = _line_of(text, m.start())
    return out


def _call_name(node: ast.AST) -> str:
    """WHAT:       name of the called function: `Column` for Column(...) and sa.Column(...).
    WHY:          ORM columns are recognised by the constructor name.
    RUNS WHEN:    columns_from_orm().
    PARAMS:       node: a value node.
    RETURNS:      the name, or "" when it is not a call.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    if not isinstance(node, ast.Call):
        return ""
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def _assignments(cls: ast.ClassDef) -> List[Tuple[str, Optional[ast.AST], int]]:
    """WHAT:       (attribute name, assigned value, line) for every plain or annotated assignment of a class body.
    WHY:          ORM tables and columns are class attributes; keeps _orm_class() under the complexity limit.
    RUNS WHEN:    _orm_class().
    PARAMS:       cls: a class definition.
    RETURNS:      the assignments in source order.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    out = []
    for st in cls.body:
        targets = st.targets if isinstance(st, ast.Assign) else [st.target] if isinstance(st, ast.AnnAssign) else []
        out += [(t.id, getattr(st, "value", None), st.lineno) for t in targets if isinstance(t, ast.Name)]
    return out


def _orm_class(cls: ast.ClassDef) -> Tuple[Optional[str], Dict[str, int]]:
    """WHAT:       (table name or None, {column: line}) of one class body.
    WHY:          keeps columns_from_orm() small; a string first argument of Column renames the column.
    RUNS WHEN:    columns_from_orm().
    PARAMS:       cls: a class definition.
    RETURNS:      (table, columns).
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    table, cols = None, {}
    for name, value, line in _assignments(cls):
        if name == "__tablename__" and isinstance(value, ast.Constant):
            table = str(value.value).lower()
        elif _call_name(value) in COLUMN_CALLS:
            first = value.args[0] if value.args else None
            col = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else name
            cols[col.lower()] = line
    return table, cols


def columns_from_orm(text: str) -> Columns:
    """WHAT:       {table: {column: line}} from SQLAlchemy model classes.
    WHY:          spec D1 — the ORM side of the symmetric difference.
    RUNS WHEN:    rules_data, tests.
    PARAMS:       text: Python source.
    RETURNS:      the column map ({} when the file does not parse).
    TEST:         tests/test_review_rules_phase1.py::test_schema_set_parses_sql_and_orm
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return {}
    out: Columns = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            table, cols = _orm_class(node)
            if table:
                out.setdefault(table, {}).update(cols)
    return out


def rls_tables(text: str) -> Dict[str, int]:
    """WHAT:       {table: line} of tables with ENABLE ROW LEVEL SECURITY or a CREATE POLICY.
    WHY:          spec D3 — the subtrahend of the set difference.
    RUNS WHEN:    rules_data.TenantRls.
    PARAMS:       text: SQL or Python holding SQL.
    RETURNS:      the table map.
    TEST:         tests/test_review_rules_phase1.py::test_d3_tenant_table_without_rls_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new
                  2026-12-05 · LilCheesy · code standard PR review fixes · edit: FOREACH … IN ARRAY loop form"""
    text = _blank_comments(text)
    out = {(m.group(1) or m.group(2)).lower(): _line_of(text, m.start()) for m in RLS.finditer(text)}
    for m in ARRAY_LOOP.finditer(text):
        if re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", m.group("body"), re.I):
            out.update({t.lower(): _line_of(text, m.start()) for t in re.findall(r"'(\w+)'", m.group("names"))})
    return out


def seeded_tables(text: str) -> Dict[str, int]:
    """WHAT:       {table: first line} of every INSERT INTO target.
    WHY:          spec D4 — seed sets compared across databases.
    RUNS WHEN:    rules_data.SeedEverywhere.
    PARAMS:       text: SQL or Python holding SQL.
    RETURNS:      the table map.
    TEST:         tests/test_review_rules_phase1.py::test_d4_seed_only_on_one_database_warns
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    out: Dict[str, int] = {}
    for m in INSERT.finditer(text):
        out.setdefault(m.group(1).lower(), _line_of(text, m.start()))
    return out
