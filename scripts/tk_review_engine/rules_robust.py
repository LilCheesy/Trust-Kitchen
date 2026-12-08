"""Phase 3a rules: tenant filter (S2), fail-closed flags (S10), safe schema changes (D2), bounded lists (D6), no
queries in loops (D7), resources closed on every path (R4), money not computed in float (R2).

WHAT:       S2 — SQL on a table holding the tenant column must filter on it. S10 — a new security flag named
            ALLOW_* / DISABLE_* / SKIP_* must default to off. D2 — a new NOT NULL column needs a DEFAULT; a dropped
            column needs a migration note. D6 — a list route's SELECT has a LIMIT. D7 — no database call inside a
            loop. R4 — a resource opened outside `with` is closed in a `finally` (or handed to the caller). R2 —
            money computed with float and no rounding / Decimal (SUSPECT).
WHY:        Code standard spec S2, S10, D2, D6, D7, R2, R4 + A3b, A12 step 4 (approved 01/12/2026).
RUNS WHEN:  engine.review(): file rules per changed Python file (only code touching added lines); D2 once per change.
AFFECTS:    Reads the configured schema sources under ctx.root. Writes nothing.
CAUTION:    S2 / D6 read SQL from string literals (f-strings: SUSPECT); dynamic SQL from other places is not seen.
            R4 is structural: close() in a finally that covers the use, `with`, or returning the resource; a close()
            in straight-line code does not count, because an exception before it skips it (spec: every path).
            D7 sees loops and comprehensions in the same function only.
CHANGED:    2026-12-01 · LilCheesy · code standard phase 3a · new
"""
from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional, Set

from .core import BLOCK, SURE, SUSPECT, WARN, ChangedFile, Context, Evidence, Finding, RuleBase
from .diff_model import FileDiff
from .rules_data import _files, _read
from .rules_sec import _route
from .rules_taint import changed_functions
from .rules_text import ChangeRule
from .schema_set import columns_from_orm, columns_from_sql
from .taint import call_name

SQL_VERB = re.compile(r"^\s*(SELECT|UPDATE|DELETE)\b", re.I)
SQL_TABLES = re.compile(r"\b(?:FROM|JOIN|UPDATE)\s+[\"`]?(\w+)", re.I)
WHERE = re.compile(r"\bWHERE\b(?P<cond>.*)", re.I | re.S)
TRUTHY = ("1", "true", "yes", "on", "y")
ADD_COLUMN = re.compile(r"ALTER\s+TABLE\s+[\"`]?(\w+)[\"`]?\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?(\w+)(?P<rest>.*)",
                        re.I)
SQL_COL_DECL = re.compile(r"^\s*[\"`]?(\w+)[\"`]?\s+(?:TEXT|INTEGER|INT|REAL|NUMERIC|BOOLEAN|BLOB|VARCHAR|CHAR|"
                          r"TIMESTAMP|DATE|JSON|JSONB|UUID|BIGINT|SMALLINT|DOUBLE|FLOAT|SERIAL|DECIMAL)\b", re.I)
ORM_COL_DECL = re.compile(r"^\s*(\w+)\s*(?::[^=]*)?=\s*(?:\w+\.)?(?:Column|mapped_column)\(")
LOOP_TYPES = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _sql_text(node: ast.AST) -> Optional[str]:
    """WHAT:       the SQL text of a string literal or an f-string (values shown as ?), or None when not SQL.
    WHY:          S2 / D6 judge the query text written in the code.
    RUNS WHEN:    TenantFilter, ListNoLimit.
    PARAMS:       node: an expression node.
    RETURNS:      the text or None.
    TEST:         tests/test_review_rules_phase3a.py::test_s2_query_on_tenant_table_without_filter_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = node.value
    elif isinstance(node, ast.JoinedStr):
        text = "".join(v.value if isinstance(v, ast.Constant) else "?" for v in node.values)
    else:
        return None
    return text if SQL_VERB.match(text) else None


def _added_nodes(fn: ast.AST, f: ChangedFile, types: tuple) -> List[ast.AST]:
    """WHAT:       nodes of the given types inside fn whose line was added by the change.
    WHY:          spec AC-02 — only new or changed code is judged.
    RUNS WHEN:    every file rule here.
    PARAMS:       fn: function; f: changed file; types: ast node classes.
    RETURNS:      the nodes in source order.
    TEST:         tests/test_review_rules_phase3a.py::test_d7_query_inside_loop_warns
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    added = set(f.added)
    return sorted((n for n in ast.walk(fn) if isinstance(n, types) and getattr(n, "lineno", 0) in added),
                  key=lambda n: (n.lineno, n.col_offset))


def tenant_tables(ctx: Context) -> Set[str]:
    """WHAT:       tables that hold the tenant column in any configured schema source.
    WHY:          spec A3b S2 — the "tables with tenant" set comes from SchemaSet.
    RUNS WHEN:    TenantFilter.detect().
    PARAMS:       ctx: run context (schema_sources, tenant_column).
    RETURNS:      table names (lower case); empty when no schema is configured.
    TEST:         tests/test_review_rules_phase3a.py::test_s2_quiet_with_tenant_filter_or_other_table
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    col = ctx.config["tenant_column"]
    out: Set[str] = set()
    for kind, globs in (ctx.config.get("schema_sources") or {}).items():
        parse = columns_from_orm if kind == "orm" else columns_from_sql
        for p in _files(ctx, globs):
            out |= {t for t, cols in parse(_read(ctx, p)).items() if col in cols}
    return out


class _FnRule(RuleBase):
    """WHAT:       base of the per-function rules here: Python, not tests, parsed.
    WHY:          one applies() for six rules.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and not f.is_test and f.tree is not None

    @staticmethod
    def line(f: ChangedFile, n: int) -> str:
        """WHAT:       stripped text of line n ("" when out of range).
        WHY:          spec A6 — evidence quotes the line a reader opens.
        RUNS WHEN:    detect() of the subclasses.
        PARAMS:       f: file; n: 1-based line.
        RETURNS:      the text.
        TEST:         tests/test_review_rules_phase3a.py::test_s2_query_on_tenant_table_without_filter_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        return f.lines[n - 1].strip() if 0 < n <= len(f.lines) else ""


class TenantFilter(_FnRule):
    """WHAT:       S2 (see module docstring).
    WHY:          spec S2: a query on tenant data without the tenant condition returns other tenants' rows.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S2"
    standard = "CWE-639 (Authorization Bypass Through User-Controlled Key)"
    asvs = ("v5.0.0-8.2.2", "v5.0.0-8.4.1")  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    severity = BLOCK
    certainty = SURE
    algorithm = "SQL clause split (FROM / JOIN / UPDATE … WHERE) against the tenant-table set of SchemaSet"
    title = "queries on tenant tables filter on the tenant column"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        tables = tenant_tables(ctx)
        col = ctx.config["tenant_column"]
        out: List[Finding] = []
        for fn in changed_functions(f) if tables else []:
            for node in _added_nodes(fn, f, (ast.Constant, ast.JoinedStr)):
                text = _sql_text(node)
                hit = self._unfiltered(text, tables, col) if text else None
                if hit:
                    sure = SURE if isinstance(node, ast.Constant) else SUSPECT
                    ev = [Evidence(1, f.path, node.lineno, self.line(f, node.lineno), "SINK")]
                    out.append(self.make(f.path, node.lineno, ev,
                                         f"Query on `{hit}` (holds `{col}`) has no `{col}` condition: one tenant reads "
                                         f"or changes another tenant's rows.",
                                         f"Add `{col} = ?` to the WHERE clause with the caller's tenant.",
                                         certainty=sure))
        return out

    @staticmethod
    def _unfiltered(text: str, tables: Set[str], col: str) -> Optional[str]:
        """WHAT:       the first tenant table the SQL touches when its WHERE lacks the tenant column, else None.
        WHY:          spec A3b S2 algorithm.
        RUNS WHEN:    detect(), per SQL literal.
        PARAMS:       text: SQL; tables: tenant tables; col: tenant column.
        RETURNS:      table name or None.
        TEST:         tests/test_review_rules_phase3a.py::test_s2_query_on_tenant_table_without_filter_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        touched = [t.lower() for t in SQL_TABLES.findall(text) if t.lower() in tables]
        m = WHERE.search(text)
        filtered = bool(m) and col.lower() in m.group("cond").lower()
        return touched[0] if touched and not filtered else None


class FailClosed(_FnRule):
    """WHAT:       S10 (see module docstring) — module-level code is judged too.
    WHY:          spec S10: a security switch that defaults to "on" for the dangerous side ships open by accident.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S10"
    standard = "CWE-1188 (Initialization of a Resource with an Insecure Default)"
    asvs = ()  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    severity = WARN
    certainty = SURE
    algorithm = "AST: ALLOW_ / DISABLE_ / SKIP_ names assigned True or read from env with a truthy default"
    title = "security flags default to the safe side"

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        return f.kind == "python" and not f.is_test and f.tree is not None

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        pat = re.compile(ctx.config["fail_closed_flag_pattern"])
        lines: Dict[int, str] = {}
        for node in ast.walk(f.tree):
            name = self._flag(node, pat)
            if name and node.lineno in f.added:
                lines.setdefault(node.lineno, name)
        return [self.make(f.path, ln, [Evidence(1, f.path, ln, self.line(f, ln), "DECL")],
                          f"Security flag `{name}` defaults to the dangerous side: a missing setting opens the check.",
                          f"Default `{name}` to false / \"0\" and turn it on explicitly where needed.")
                for ln, name in sorted(lines.items())]

    @staticmethod
    def _flag(node: ast.AST, pat: re.Pattern) -> Optional[str]:
        """WHAT:       the flag name when node sets / reads a flag with a truthy default, else None.
        WHY:          `X = True`, `getenv("X", "true")`, `environ.get("X", "1")` are the shapes seen.
        RUNS WHEN:    detect(), per node.
        PARAMS:       node: ast node; pat: flag name pattern.
        RETURNS:      name or None.
        TEST:         tests/test_review_rules_phase3a.py::test_s10_security_flag_default_true_warns
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        truthy = lambda v: isinstance(v, ast.Constant) and (v.value is True or str(v.value).lower() in TRUTHY)  # noqa: E731
        if isinstance(node, ast.Assign) and truthy(node.value):
            return next((t.id for t in node.targets if isinstance(t, ast.Name) and pat.match(t.id)), None)
        if call_name(node) in ("getenv", "get") and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant):
            name = str(node.args[0].value)
            return name if pat.match(name) and truthy(node.args[1]) else None
        return None


class SafeSchemaChange(ChangeRule):
    """WHAT:       D2 (see module docstring).
    WHY:          spec D2: NOT NULL without DEFAULT fails on existing rows; a dropped column loses data silently.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    id = "D2"
    group = "D"
    severity = BLOCK
    certainty = SURE
    algorithm = "diff of schema sources: added NOT NULL without DEFAULT on existing tables; removed column declarations"
    title = "schema changes keep existing rows valid and data migrated"

    def detect_change(self, ctx: Context) -> List[Finding]:
        kinds = ctx.config.get("schema_sources") or {}
        paths = {p: kind for kind, globs in kinds.items() for p in _files(ctx, globs)}
        out: List[Finding] = []
        noted = bool(re.search(ctx.config["migration_note_pattern"], ctx.pr_body or ""))
        for d in ctx.diff_files:
            kind = paths.get(d.path)
            if kind is None or d.status == "deleted":
                continue
            text = _read(ctx, d.path)
            out += self._orm_not_null(d, text) if kind == "orm" else self._sql_not_null(d)
            out += [] if noted else self._dropped(d, text, kind)
        return out

    def _sql_not_null(self, d: FileDiff) -> List[Finding]:
        """WHAT:       added `ALTER TABLE … ADD COLUMN … NOT NULL` lines without DEFAULT.
        WHY:          existing rows get no value for the new column, so the statement fails or needs a backfill.
        RUNS WHEN:    detect_change(), per SQL source in the diff.
        PARAMS:       d: the FileDiff.
        RETURNS:      findings.
        TEST:         tests/test_review_rules_phase3a.py::test_d2_add_not_null_column_without_default_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        out = []
        for ln, text in sorted(d.added.items()):
            m = ADD_COLUMN.search(text)
            if m and "NOT NULL" in m.group("rest").upper() and "DEFAULT" not in m.group("rest").upper():
                out.append(self._at(d.path, ln, text, f"{m.group(1)}.{m.group(2)}"))
        return out

    def _orm_not_null(self, d: FileDiff, text: str) -> List[Finding]:
        """WHAT:       added ORM columns with nullable=False and no default / server_default on a class whose table
                      already existed (its __tablename__ line is not new).
        WHY:          same harm as the SQL case, written through the ORM.
        RUNS WHEN:    detect_change(), per ORM source in the diff.
        PARAMS:       d: the FileDiff; text: the file now.
        RETURNS:      findings.
        TEST:         tests/test_review_rules_phase3a.py::test_d2_orm_new_not_null_column_on_existing_table
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        out = []
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            table = _tablename(cls)
            if table is None or table.lineno in d.added:  # a new table has no old rows
                continue
            out += [self._at(d.path, st.lineno, d.added[st.lineno], f"{table.value.value}.{_target(st)}")
                    for st in cls.body if st.lineno in d.added and self._not_null_no_default(getattr(st, "value", None))]
        return out

    @staticmethod
    def _not_null_no_default(value: Optional[ast.AST]) -> bool:
        """WHAT:       True for Column(..., nullable=False) / mapped_column(...) with no default and no primary_key.
        WHY:          spec D2 — the ORM spelling of "NOT NULL without DEFAULT"; kept apart for the complexity limit.
        RUNS WHEN:    _orm_not_null().
        PARAMS:       value: assigned value.
        RETURNS:      bool.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        if call_name(value) not in ("Column", "mapped_column"):
            return False
        kw = {k.arg: k.value for k in value.keywords}
        not_null = isinstance(kw.get("nullable"), ast.Constant) and kw["nullable"].value is False
        return not_null and not ({"default", "server_default", "primary_key"} & set(kw))

    def _dropped(self, d: FileDiff, text: str, kind: str) -> List[Finding]:
        """WHAT:       removed column declarations whose column no longer exists in the file.
        WHY:          spec D2 — dropping / renaming a column needs a migration note in the PR.
        RUNS WHEN:    detect_change(), when the PR body has no migration note.
        PARAMS:       d: FileDiff; text: file now; kind: source kind.
        RETURNS:      findings.
        TEST:         tests/test_review_rules_phase3a.py::test_d2_dropped_column_blocks_unless_pr_notes_migration
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        now = columns_from_orm(text) if kind == "orm" else columns_from_sql(text)
        still = {c for cols in now.values() for c in cols}
        decl = ORM_COL_DECL if kind == "orm" else SQL_COL_DECL
        gone = sorted({m.group(1).lower() for m in map(decl.match, d.removed) if m} - still)
        return [self.make(d.path, 0, [Evidence(1, d.path, 0, f"removed: {c}", "MISSING")],
                          f"Column `{c}` was removed from {d.path}: its data is dropped and code or reports reading it "
                          f"break, with no migration note in the PR.",
                          "Write the migration in the PR (copy / backfill, how old data was checked) under a "
                          "Migration heading, or keep the column.") for c in gone]

    def _at(self, path: str, line: int, text: str, col: str) -> Finding:
        """WHAT:       the NOT NULL finding for one added column line.
        WHY:          shared shape of the SQL and ORM cases.
        RUNS WHEN:    _sql_not_null(), _orm_not_null().
        PARAMS:       path: file; line: 1-based line; text: the line; col: table.column.
        RETURNS:      the finding.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        return self.make(path, line, [Evidence(1, path, line, text.strip(), "DECL")],
                         f"New column `{col}` is NOT NULL without a DEFAULT: existing rows have no value, so the change "
                         f"fails or leaves the table inconsistent.",
                         "Give it a DEFAULT (server_default) or add it nullable, backfill, then make it NOT NULL.")


def _tablename(cls: ast.ClassDef) -> Optional[ast.Assign]:
    """WHAT:       the `__tablename__ = "…"` statement of a class body, or None.
    WHY:          keeps _orm_not_null() under the complexity limit (spec C7); its line tells whether the table is new.
    RUNS WHEN:    SafeSchemaChange._orm_not_null().
    PARAMS:       cls: class definition.
    RETURNS:      the assignment or None.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    return next((s for s in cls.body if isinstance(s, ast.Assign) and
                 any(getattr(t, "id", "") == "__tablename__" for t in s.targets)), None)


def _target(st: ast.stmt) -> str:
    """WHAT:       the assigned attribute name of a class-body statement ("?" when not a simple name).
    WHY:          the finding names the column.
    RUNS WHEN:    SafeSchemaChange._orm_not_null().
    PARAMS:       st: Assign / AnnAssign.
    RETURNS:      the name.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    t = st.targets[0] if isinstance(st, ast.Assign) else getattr(st, "target", None)
    return getattr(t, "id", "?")


class ListNoLimit(_FnRule):
    """WHAT:       D6 (see module docstring).
    WHY:          spec D6: an unbounded list grows with the data until the page and the database time out.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "D6"
    standard = "CWE-770 (Allocation of Resources Without Limits or Throttling)"
    asvs = ("v5.0.0-15.2.2",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "D"
    severity = WARN
    certainty = SURE
    algorithm = "list route (GET without a path parameter) with a SELECT literal that has no LIMIT"
    title = "list endpoints are bounded"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        for fn in changed_functions(f):
            path = _list_path(fn)
            for node in _added_nodes(fn, f, (ast.Constant, ast.JoinedStr)) if path else []:
                if _unbounded_select(_sql_text(node) or ""):
                    out.append(self.make(f.path, node.lineno,
                                         [Evidence(1, f.path, node.lineno, self.line(f, node.lineno), "SINK")],
                                         f"List route `GET {path}` selects without LIMIT: the response grows with the "
                                         f"data until it times out.", "Add LIMIT / OFFSET (or a cursor) with a cap."))
        return out


def _list_path(fn: ast.AST) -> str:
    """WHAT:       the path of a GET route without path parameters (a list endpoint), else "".
    WHY:          spec D6 — only list routes must be bounded; `/items/{id}` returns one row.
    RUNS WHEN:    ListNoLimit.detect().
    PARAMS:       fn: function node.
    RETURNS:      the path or "".
    TEST:         tests/test_review_rules_phase3a.py::test_d6_list_route_without_limit_warns
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    dec = _route(fn, ["get"])
    path = str(dec.args[0].value) if dec is not None and dec.args and isinstance(dec.args[0], ast.Constant) else ""
    return path if "{" not in path else ""


def _unbounded_select(text: str) -> bool:
    """WHAT:       True for a SELECT with no LIMIT / FETCH FIRST and no COUNT(.
    WHY:          spec A3b D6 algorithm.
    RUNS WHEN:    ListNoLimit.detect().
    PARAMS:       text: SQL text ("" = not SQL).
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3a.py::test_d6_list_route_without_limit_warns
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    return text.upper().lstrip().startswith("SELECT") and not re.search(r"\b(LIMIT|FETCH\s+FIRST|COUNT\s*\()", text, re.I)


class QueryInLoop(_FnRule):
    """WHAT:       D7 (see module docstring).
    WHY:          spec D7: one query per item (N+1) turns a page of 100 items into 100 round trips.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    id = "D7"
    group = "D"
    severity = WARN
    certainty = SURE
    algorithm = "database calls nested in loop bodies / comprehensions of the same function (structured loops)"
    title = "no database calls inside loops"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        calls = set(ctx.config["sql_exec_calls"]) | {"query"}
        seen: Set[int] = set()
        out: List[Finding] = []
        for fn in changed_functions(f):
            for loop in (n for n in ast.walk(fn) if isinstance(n, LOOP_TYPES)):
                once = _runs_once(loop)
                for c in _added_nodes(loop, f, (ast.Call,)):
                    if call_name(c) in calls and c.lineno not in seen and id(c) not in once:
                        seen.add(c.lineno)
                        out.append(self.make(f.path, c.lineno,
                                             [Evidence(1, f.path, loop.lineno, self.line(f, loop.lineno), "SOURCE"),
                                              Evidence(2, f.path, c.lineno, self.line(f, c.lineno), "SINK")],
                                             f"`{call_name(c)}()` runs once per loop item (N+1 queries).",
                                             "Fetch all items in one query (WHERE id IN (...)) before the loop."))
        return out


def _runs_once(loop: ast.AST) -> Set[int]:
    """WHAT:       ids of every node in the part of a loop that runs once: `for x in <here>` / `[… for x in <here>]`.
    WHY:          spec D7 — a query that feeds the loop is one query, not N; the comprehension form was a real false
                  alarm on a measured repo (`[dict(r) for r in s.execute(stmt).mappings().all()]`).
    RUNS WHEN:    QueryInLoop.detect(), per loop.
    PARAMS:       loop: a LOOP_TYPES node.
    RETURNS:      set of id(node); empty for while loops (their test runs every turn).
    CAUTION:      Only the FIRST generator's source runs once; a second `for` in a comprehension re-runs per outer item.
    TEST:         tests/test_review_rules_phase3a.py::test_d7_query_in_comprehension_source_is_quiet
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    src = getattr(loop, "iter", None) or (loop.generators[0].iter if getattr(loop, "generators", None) else None)
    return {id(n) for n in ast.walk(src)} if src is not None else set()


class CloseResource(_FnRule):
    """WHAT:       R4 (see module docstring).
    WHY:          spec R4: an exception between open and close leaks the handle; enough leaks stop the process.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "R4"
    standard = "CWE-772 (Missing Release of Resource after Effective Lifetime)"
    asvs = ()  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "R"
    severity = BLOCK
    certainty = SURE
    algorithm = "structural post-dominance: close() in a finally (or with / returned to the caller) after the open"
    title = "opened files and connections are closed on every path"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        openers = set(ctx.config["resource_openers"])
        out: List[Finding] = []
        for fn in changed_functions(f):
            for st in _added_nodes(fn, f, (ast.Assign,)):
                name = getattr(st.targets[0], "id", None)
                if name and call_name(st.value) in openers and not self._safe(fn, name):
                    out.append(self.make(f.path, st.lineno,
                                         [Evidence(1, f.path, st.lineno, self.line(f, st.lineno), "SOURCE"),
                                          Evidence(2, f.path, 0, f"no {name}.close() in a finally", "MISSING")],
                                         f"`{name}` is opened but not closed on the error path: an exception before "
                                         f"close() leaks it.", f"Use `with {call_name(st.value)}(...) as {name}:` or "
                                         f"close it in a finally."))
        return out

    @staticmethod
    def _safe(fn: ast.AST, name: str) -> bool:
        """WHAT:       True when `name` is closed in a finally, returned / yielded, or used as a context manager.
        WHY:          those are the shapes where every path (incl. exceptions) releases or hands over the resource.
        RUNS WHEN:    detect(), per opened resource.
        PARAMS:       fn: the function; name: variable holding the resource.
        RETURNS:      bool.
        TEST:         tests/test_review_rules_phase3a.py::test_r4_open_without_close_on_error_path_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
        return any(_closes_in_finally(n, name) or _hands_over(n, name) for n in ast.walk(fn))


def _closes_in_finally(n: ast.AST, name: str) -> bool:
    """WHAT:       True when n is a try whose finally calls `name.close()`.
    WHY:          a finally runs on every path, exceptions included (spec A3b R4 post-dominance).
    RUNS WHEN:    CloseResource._safe().
    PARAMS:       n: any node; name: resource variable.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3a.py::test_r4_open_without_close_on_error_path_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    if not isinstance(n, ast.Try):
        return False
    calls = (c for s in n.finalbody for c in ast.walk(s) if isinstance(c, ast.Call))
    return any(call_name(c) == "close" and getattr(getattr(c.func, "value", None), "id", "") == name for c in calls)


def _hands_over(n: ast.AST, name: str) -> bool:
    """WHAT:       True when n returns / yields `name` or uses it as a context manager.
    WHY:          the caller (or the with block) then owns closing it.
    RUNS WHEN:    CloseResource._safe().
    PARAMS:       n: any node; name: resource variable.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3a.py::test_r4_open_without_close_on_error_path_blocks
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    if isinstance(n, (ast.Return, ast.Yield)):
        return getattr(n.value, "id", None) == name
    return isinstance(n, ast.withitem) and getattr(n.context_expr, "id", None) == name


class MoneyFloat(_FnRule):
    """WHAT:       R2 (see module docstring).
    WHY:          spec R2: float sums drift (0.1 + 0.2 ≠ 0.3); money needs explicit rounding or Decimal.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    id = "R2"
    group = "R"
    severity = WARN
    certainty = SUSPECT
    algorithm = "money-named function or variables computing with float, no round() / Decimal in the function"
    title = "money is rounded on purpose or computed in Decimal"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        pat = re.compile(ctx.config["money_name_pattern"])
        out: List[Finding] = []
        for fn in changed_functions(f):
            if _money_float(fn, pat):
                out.append(self.make(f.path, fn.lineno, [Evidence(1, f.path, fn.lineno, self.line(f, fn.lineno),
                                                                  "DECL")],
                                     f"`{fn.name}` computes money with float and never rounds: totals drift by "
                                     f"fractions and differ from the invoice.",
                                     "Round to the currency's digits on purpose (round(x, 2)) or use Decimal; add a "
                                     "test for the rounding."))
        return out


def _money_float(fn: ast.AST, pat: re.Pattern) -> bool:
    """WHAT:       True when a money-named function / variable computes with float and the function never rounds.
    WHY:          spec A3b R2 algorithm; kept apart for the complexity limit.
    RUNS WHEN:    MoneyFloat.detect().
    PARAMS:       fn: function; pat: money name pattern.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3a.py::test_r2_money_float_without_rounding_is_suspect
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 3a · new"""
    nodes = list(ast.walk(fn))
    names = {fn.name} | {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    called = {call_name(n) for n in nodes}
    floats = "float" in called or any(isinstance(n, ast.Constant) and isinstance(n.value, float) for n in nodes)
    return any(pat.search(x) for x in names) and floats and not ({"round", "Decimal", "quantize"} & called)


RULES = [TenantFilter, FailClosed, ListNoLimit, QueryInLoop, CloseResource, MoneyFloat]
CHANGE_RULES = [SafeSchemaChange]
