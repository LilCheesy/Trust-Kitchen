"""Data rules D1, D3, D4: the schema is declared the same in every place, tables holding tenant data are under
row-level security, and seed data is loaded on every supported database.

WHAT:       D1 — symmetric difference of the {table: columns} sets of every schema source kind (e.g. sqlite,
            postgres, orm); D3 — tables with the tenant column minus tables with RLS; D4 — tables seeded for one
            database kind minus tables seeded for another. Only elements the change touches are reported.
WHY:        Code standard spec D1, D3, D4 + A3b, AC-17. "Already seen" defects: an ORM column missing from the SQLite
            schema broke every test that touched it; seeds that ran on SQLite but not on Postgres left the
            permission tables empty, so every permission check failed.
RUNS WHEN:  engine.review(), once per change, when the repo lists its sources in standard.json
            (`schema_sources`, `seed_sources`: {kind: [globs]}).
AFFECTS:    Reads the listed source files under ctx.root. Writes nothing.
CAUTION:    "Touched" = the table or column name appears as a word in an added line of a listed source file. With
            fewer than two kinds configured D1 / D4 are silent (nothing to compare), never "clean by default".
CHANGED:    2026-12-01 · LilCheesy · code standard phase 1 · new
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SchemaSets = Dict[str, Tuple[List[str], Dict[str, Dict[str, Tuple[str, int]]]]]
SeedSets = Dict[str, Tuple[List[str], Dict[str, Tuple[str, int]]]]

from .core import BLOCK, SURE, WARN, Context, Evidence, Finding
from .rules_text import ChangeRule
from .schema_set import columns_from_orm, columns_from_sql, rls_tables, seeded_tables

WORD = re.compile(r"[A-Za-z_]\w*")


def _files(ctx: Context, globs: List[str]) -> List[str]:
    """WHAT:       repo-relative paths under ctx.root matching any glob.
    WHY:          sources are named by glob in standard.json.
    RUNS WHEN:    every rule here.
    PARAMS:       ctx: run context; globs: patterns relative to the repo root.
    RETURNS:      sorted paths.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    out: Set[str] = set()
    for g in globs:
        out |= {p.relative_to(ctx.root).as_posix() for p in ctx.root.glob(g) if p.is_file()}
    return sorted(out)


def _touched(ctx: Context, paths: List[str]) -> Set[str]:
    """WHAT:       lower-case words of the lines this change added to the given files.
    WHY:          only schema elements the change touches are reported (old drift is not this PR's fault).
    RUNS WHEN:    every rule here.
    PARAMS:       ctx: run context (diff_files); paths: source files.
    RETURNS:      set of words.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    words: Set[str] = set()
    for d in ctx.diff_files:
        if d.path in paths:
            for text in d.added.values():
                words |= {w.lower() for w in WORD.findall(text)}
    return words


def _read(ctx: Context, path: str) -> str:
    """WHAT:       text of a repo file ("" when missing).
    WHY:          a missing source must not crash the rule.
    RUNS WHEN:    every rule here.
    PARAMS:       ctx: run context; path: repo-relative path.
    RETURNS:      the text.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    p = Path(ctx.root) / path
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""


class SchemaEverywhere(ChangeRule):
    """WHAT:       rule D1 (see module docstring).
    WHY:          spec D1, AC-17.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    id = "D1"
    group = "D"
    severity = BLOCK
    certainty = SURE
    algorithm = "schema set per source kind, symmetric difference on touched tables / columns"
    title = "a schema change is made in every place that declares the schema"

    def detect_change(self, ctx: Context) -> List[Finding]:
        kinds = self._sets(ctx)
        if len(kinds) < 2:
            return []
        touched = _touched(ctx, [p for paths, _ in kinds.values() for p in paths])
        out: List[Finding] = []
        for table in sorted({t for _, cols in kinds.values() for t in cols}):
            out += self._table(kinds, table, touched)
        return out

    def _table(self, kinds: SchemaSets, table: str, touched: Set[str]) -> List[Finding]:
        """WHAT:       D1 findings for one table: every touched column some kinds declare and others lack.
        WHY:          keeps detect_change() under the complexity limit (spec C7); one table at a time.
        RUNS WHEN:    detect_change(), per table of the union.
        PARAMS:       kinds: {kind: (files, columns)}; table: table name; touched: words added by the change.
        RETURNS:      findings.
        TEST:         tests/test_review_rules_phase1.py::test_d1_orm_column_missing_in_sqlite_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        have = {k: v[1][table] for k, v in kinds.items() if table in v[1]}
        out: List[Finding] = []
        for col in sorted({c for cols in have.values() for c in cols} & touched):
            missing = [k for k in have if col not in have[k]]
            if missing:
                out.append(self._finding(kinds, table, col, have, missing))
        return out

    def _sets(self, ctx: Context) -> SchemaSets:
        """WHAT:       {kind: (files, {table: {column: (file, line)}})} for every configured source kind.
        WHY:          one set per place that declares the schema.
        RUNS WHEN:    detect_change().
        PARAMS:       ctx: run context (config schema_sources).
        RETURNS:      the sets; kinds without files are left out.
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        out = {}
        for kind, globs in sorted((ctx.config.get("schema_sources") or {}).items()):
            paths = _files(ctx, globs)
            merged: Dict[str, Dict[str, Tuple[str, int]]] = {}
            for p in paths:
                parse = columns_from_orm if kind == "orm" else columns_from_sql
                for table, cols in parse(_read(ctx, p)).items():
                    merged.setdefault(table, {}).update({c: (p, ln) for c, ln in cols.items()})
            if paths:
                out[kind] = (paths, merged)
        return out

    def _finding(self, kinds: SchemaSets, table: str, col: str, have: dict, missing: List[str]) -> Finding:
        """WHAT:       the D1 finding for one column declared in some kinds and missing in others.
        WHY:          evidence shows the declaration (DECL) and the place that lacks it (MISSING).
        RUNS WHEN:    detect_change().
        PARAMS:       kinds: the sets; table: table name; col: column name; have: kind → columns of that table;
                      missing: kinds lacking the column.
        RETURNS:      the finding.
        TEST:         tests/test_review_rules_phase1.py::test_d1_orm_column_missing_in_sqlite_blocks
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        decl_kind = next(k for k in sorted(have) if col in have[k])
        file, line = have[decl_kind][col]
        steps = [Evidence(1, file, line, f"{table}.{col}", "DECL")]
        steps += [Evidence(i, kinds[k][0][0], 0, f"{table} has no column {col}", "MISSING")
                  for i, k in enumerate(missing, 2)]
        why = (f"Column `{table}.{col}` is declared for {decl_kind} ({file}:{line}) but not for "
               f"{', '.join(missing)}: code reading it works on one database and fails on the other.")
        fix = f"Add `{col}` to `{table}` in every schema place ({', '.join(missing)}), or remove it everywhere."
        return self.make(file, line, steps, why, fix)


class TenantRls(ChangeRule):
    """WHAT:       rule D3: a touched table with the tenant column must have row-level security in the postgres
                  sources.
    WHY:          spec D3 — without RLS one tenant's query can read another tenant's rows.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    id = "D3"
    group = "D"
    severity = BLOCK
    certainty = SURE
    algorithm = "set difference: tables with the tenant column minus tables with RLS"
    title = "tables holding tenant data are under row-level security"

    def detect_change(self, ctx: Context) -> List[Finding]:
        paths = _files(ctx, (ctx.config.get("schema_sources") or {}).get("postgres", []))
        text = {p: _read(ctx, p) for p in paths}
        secured = {t for p in paths for t in rls_tables(text[p])}
        touched = _touched(ctx, paths)
        col = ctx.config["tenant_column"]
        out: List[Finding] = []
        for p in paths:
            for table, cols in sorted(columns_from_sql(text[p]).items()):
                if col in cols and table not in secured and table in touched:
                    ev = [Evidence(1, p, cols[col], f"{table}.{col}", "DECL"),
                          Evidence(2, p, 0, f"no ENABLE ROW LEVEL SECURITY / CREATE POLICY for {table}", "MISSING")]
                    out.append(self.make(p, cols[col], ev,
                                         f"Table `{table}` holds `{col}` but has no row-level security: a query "
                                         f"without the tenant filter returns every tenant's rows.",
                                         f"Add `ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;` and a policy on "
                                         f"`{col}`."))
        return out


class SeedEverywhere(ChangeRule):
    """WHAT:       rule D4: a table seeded for one database kind is seeded for every configured kind.
    WHY:          spec D4 — "already seen": permission tables seeded on SQLite only; on Postgres every permission
                  check failed.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
    id = "D4"
    group = "D"
    severity = WARN
    certainty = SURE
    algorithm = "set difference of seeded tables between database kinds"
    title = "seed data is loaded on every supported database"

    def detect_change(self, ctx: Context) -> List[Finding]:
        kinds = self._sets(ctx)
        if len(kinds) < 2:
            return []
        touched = _touched(ctx, [p for paths, _ in kinds.values() for p in paths])
        tables = sorted({t for _, seeds in kinds.values() for t in seeds} & touched)
        return [f for f in (self._table(kinds, t) for t in tables) if f is not None]

    @staticmethod
    def _sets(ctx: Context) -> SeedSets:
        """WHAT:       {kind: (files, {table: (file, line)})} of seeded tables per configured database kind.
        WHY:          keeps detect_change() under the complexity limit (spec C7); one seed set per database.
        RUNS WHEN:    detect_change().
        PARAMS:       ctx: run context (config seed_sources).
        RETURNS:      the seed sets.
        TEST:         tests/test_review_rules_phase1.py::test_d4_seed_only_on_one_database_warns
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        kinds: SeedSets = {}
        for kind, globs in sorted((ctx.config.get("seed_sources") or {}).items()):
            paths = _files(ctx, globs)
            kinds[kind] = (paths, {t: (p, ln) for p in paths for t, ln in seeded_tables(_read(ctx, p)).items()})
        return kinds

    def _table(self, kinds: SeedSets, table: str) -> Optional[Finding]:
        """WHAT:       the D4 finding for one table seeded for some kinds and not for others, or None.
        WHY:          keeps detect_change() under the complexity limit (spec C7).
        RUNS WHEN:    detect_change(), per touched seeded table.
        PARAMS:       kinds: {kind: (files, {table: (file, line)})}; table: table name.
        RETURNS:      the finding or None.
        TEST:         tests/test_review_rules_phase1.py::test_d4_seed_only_on_one_database_warns
        CHANGED:      2026-12-01 · LilCheesy · code standard phase 1 · new"""
        have = [k for k in kinds if table in kinds[k][1]]
        missing = [k for k in kinds if k not in have]
        if not missing:
            return None
        file, line = kinds[have[0]][1][table]
        ev = [Evidence(1, file, line, f"INSERT INTO {table}", "DECL")]
        ev += [Evidence(i, (kinds[k][0] or ["?"])[0], 0, f"no INSERT INTO {table}", "MISSING")
               for i, k in enumerate(missing, 2)]
        return self.make(file, line, ev,
                         f"table '{table}' is seeded for {', '.join(have)} but not for {', '.join(missing)}: "
                         f"features that need these rows break only there.",
                         f"Seed `{table}` in the {', '.join(missing)} seed too, from one shared list.")


CHANGE_RULES = [SchemaEverywhere, TenantRls, SeedEverywhere]
