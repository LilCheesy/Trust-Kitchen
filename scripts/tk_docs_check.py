#!/usr/bin/env python3
"""Docs gate: every path, command, flag and link a Markdown page names must exist in the repository.

WHAT:       Reads every Markdown file (tracked and untracked-not-ignored in a git repository, else every *.md under
            the root) and checks three things: a path in backticks names a file or folder that exists (DOC-PATH), a
            `python <script>.py --flag` command names a script that exists and flags its source defines (DOC-CMD,
            also inside fenced code), and a Markdown link reaches a file and, for #anchors, a heading (DOC-LINK).
            Paths that cannot be checked are counted, never passed silently: PLANNED (the line says "(planned)" or
            a table row has a "new" / "planned" cell), EXTERNAL (a prefix declared in the config) and TEMPLATE
            (placeholders such as <x>, {x}, *, NNNN, X.Y.Z, ...).
WHY:        Code standard spec STD-002 G10b (approved 08/12/2026; Q48 every .md is checked, Q51 a + b + c). Pages
            that name commands, files or flags that do not exist send the reader, or the next agent, down a path
            that fails.
RUNS WHEN:  tk-docs-drift, after a change that renames or removes files, scripts or flags, and in CI:
            `python .trust-kitchen/scripts/tk_docs_check.py [--root .] [--config .trust-kitchen/docs.json]
            [--json] [files...]`.
AFFECTS:    Reads files; may run `git ls-files` (read-only). Prints the report; exit 0 PASS · 1 BLOCK · 2 nothing
            checked (no Markdown file, or an unreadable / invalid config).
CAUTION:    A bare file name without a folder (`setup.py`) is not treated as a path, and a folder must end with "/":
            too many identifiers look like file names. Flags are matched as quoted strings in the script source.
TEST:       tests/test_docs_check.py
CHANGED:    2026-12-08 · LilCheesy · operations role · new
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

CODE_SPAN = re.compile(r"`([^`\n]+)`")
FENCE = re.compile(r"^\s*(?:```|~~~)")
LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?(?P<target>[^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
COMMAND = re.compile(r"\bpython3?(?:\s+-[A-Za-z]+)*\s+(?P<script>[\w./-]+\.py)\b(?P<rest>[^\n`|;&]*)")
FLAG = re.compile(r"(?<![\w-])--[a-z][\w-]*")
PATHLIKE = re.compile(r"^[\w.\-/]+$")
TEMPLATE = re.compile(r"[<>{}*]|NNNN|X\.Y\.Z|\.\.\.")
LINE_REF = re.compile(r":\d+(?:-\d+)?$")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.I)  # http:, https:, mailto:
HEADING = re.compile(r"^#{1,6}\s+(?P<text>.+?)\s*#*\s*$")
SLUG_DROP = re.compile(r"[^\w\- ]", re.U)
PLANNED_MARK = re.compile(r"\(planned\)", re.I)
PLANNED_CELLS = {"new", "planned", "create", "mới", "tạo mới"}
EXTENSIONS = {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql",
              ".sh", ".ps1", ".go", ".rs", ".java", ".cs", ".html", ".css", ".txt", ".cfg", ".ini", ".lock", ".jsonl",
              ".csv", ".xml", ".env", ".png", ".svg", ".jpg"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
DEFAULT_CONFIG = ".trust-kitchen/docs.json"
COUNTED = ("checked", "planned", "external", "template")
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2

Hit = Tuple[str, str, str]  # (kind: missing | checked | planned | external | template, rule, reason)


def load_config(path: Optional[Path], root: Path) -> Dict[str, Any]:
    """WHAT:       the docs config: {"aliases": {doc prefix: repo prefix}, "external": [prefix], "roots": [folder]}.
    WHY:          Q51b: an installed layout (`.trust-kitchen/scripts/`) maps to the source tree, paths of other
                  projects and subproject roots are declared, not guessed.
    RUNS WHEN:    main().
    PARAMS:       path: --config, or None for the default file (absent default = empty config); root: repo root.
    RETURNS:      config dict with the three keys.
    RAISES:       ValueError when the file is missing (explicit path), not JSON, has the wrong shape, or an external
                  prefix overlaps an alias prefix (the alias would never apply).
    TEST:         tests/test_docs_check.py::test_no_markdown_or_broken_config_exits_2,
                  tests/test_docs_check.py::test_external_that_shadows_an_alias_is_a_broken_config
    CHANGED:      2026-12-08 · LilCheesy · operations role · new
                  2026-12-09 · LilCheesy · operations role · edit: reject external that shadows an alias"""
    p = path if path is not None else root / DEFAULT_CONFIG
    if path is None and not p.is_file():
        return {"aliases": {}, "external": [], "roots": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"config {p}: {e}") from e
    if not _config_shape_ok(data):
        raise ValueError(f"config {p}: expected {{'aliases': {{str: str}}, 'external': [str], 'roots': [str]}}")
    shadow = [(e, a) for e in data.get("external", []) for a in data.get("aliases", {})
              if a.startswith(e) or e.startswith(a)]
    if shadow:  # external is tested first, so the alias would never apply and its paths would go unchecked
        raise ValueError(f"config {p}: external {shadow[0][0]!r} overlaps alias {shadow[0][1]!r}; "
                         "list the outside files one by one")
    return {"aliases": data.get("aliases", {}), "external": data.get("external", []), "roots": data.get("roots", [])}


def _config_shape_ok(data: Any) -> bool:
    """WHAT:       True when data is {"aliases": {str: str}, "external": [str], "roots": [str]} (keys optional).
    WHY:          a wrong shape must stop the run (exit 2), not be half used; split out to keep load_config small (C7).
    RUNS WHEN:    load_config().
    PARAMS:       data: the parsed JSON.
    RETURNS:      bool.
    CHANGED:      2026-12-09 · LilCheesy · operations role · new"""
    if not isinstance(data, dict) or not isinstance(data.get("aliases", {}), dict):
        return False
    pairs_ok = all(isinstance(k, str) and isinstance(v, str) for k, v in data.get("aliases", {}).items())
    lists = [data.get(k, []) for k in ("external", "roots")]
    return pairs_ok and all(isinstance(x, list) and all(isinstance(i, str) for i in x) for x in lists)


def _markdown_files(root: Path) -> List[Path]:
    """WHAT:       the Markdown files to check: git tracked + untracked-not-ignored, else every *.md outside SKIP_DIRS.
    WHY:          Q48: every page is checked, including ones not committed yet; ignored files are not the project's.
    RUNS WHEN:    check() with no explicit files.
    PARAMS:       root: repository root.
    RETURNS:      sorted paths.
    AFFECTS:      may start `git ls-files` in root (read-only).
    SECURITY:     argument list, no shell.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if (root / ".git").exists():
        r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.md"],
                           cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            return sorted({root / n for n in r.stdout.split("\0") if n and (root / n).is_file()})
    return sorted(p for p in root.rglob("*.md") if not SKIP_DIRS & set(p.relative_to(root).parts))


def _shape(span: str) -> Optional[str]:
    """WHAT:       "path", "template" or None for the text inside backticks.
    WHY:          only spans that clearly are paths are checked; placeholders are counted as templates (Q51c).
    RUNS WHEN:    _paths(), _commands(), _links().
    PARAMS:       span: candidate, with any trailing :line removed.
    RETURNS:      kind or None.
    CAUTION:      needs a "/" and an extension in EXTENSIONS or a trailing "/".
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if "://" in span or " " in span or "/" not in span:
        return None
    if not (span.endswith("/") or Path(TEMPLATE.sub("x", span)).suffix in EXTENSIONS):
        return None
    if TEMPLATE.search(span):
        return "template"
    return "path" if PATHLIKE.match(span) else None


def _alias(span: str, aliases: Dict[str, str]) -> str:
    """WHAT:       the span with its longest declared alias prefix replaced.
    WHY:          Q51b: documentation written for the installed layout is checked against the source tree.
    RUNS WHEN:    _resolve().
    PARAMS:       span: path as written; aliases: doc prefix → repo prefix.
    RETURNS:      path in the repository.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    for prefix in sorted(aliases, key=len, reverse=True):
        if span.startswith(prefix):
            return aliases[prefix] + span[len(prefix):]
    return span


def _is_planned(line: str) -> bool:
    """WHAT:       True when the line marks what it names as not built yet.
    WHY:          Q51a: plans and specs name files that will exist; they are counted as planned, not blocked.
    RUNS WHEN:    _scan().
    PARAMS:       line: Markdown line.
    RETURNS:      bool.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if PLANNED_MARK.search(line):
        return True
    return line.lstrip().startswith("|") and any(c.strip().lower() in PLANNED_CELLS for c in line.split("|"))


def _resolve(span: str, ctx: Dict[str, Any]) -> Tuple[str, Optional[Path]]:
    """WHAT:       classify a path span: ("template" | "external" | "checked" | "planned" | "missing", resolved path).
    WHY:          one decision for paths, command scripts and link targets.
    RUNS WHEN:    _paths(), _commands(), _links().
    PARAMS:       span: path as written; ctx: {"root", "dir", "aliases", "external", "planned"}.
    RETURNS:      (kind, existing path or None).
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    span = LINE_REF.sub("", span)
    shape = _shape(span)
    if shape != "path":
        return (shape or "skip"), None
    return _locate(span, ctx)


def _locate(span: str, ctx: Dict[str, Any]) -> Tuple[str, Optional[Path]]:
    """WHAT:       external / checked / planned / missing for a span already known to name a path.
    WHY:          links are explicit paths even without an extension (`LICENSE`); they skip the shape test.
    RUNS WHEN:    _resolve(), _links().
    PARAMS:       span: path as written; ctx: see _resolve().
    RETURNS:      (kind, existing path or None).
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    if TEMPLATE.search(span):
        return "template", None
    if any(span.startswith(p) for p in ctx["external"]):
        return "external", None
    rel = _alias(span, ctx["aliases"])
    rel = rel.removeprefix("./")
    for base in _bases(rel, ctx):
        p = base / rel.lstrip("/")
        if p.exists():
            return "checked", p
    return ("planned" if ctx["planned"] else "missing"), None


def _bases(rel: str, ctx: Dict[str, Any]) -> List[Path]:
    """WHAT:       the folders a relative path may be written from: the root, the page's folder and its ancestors up
                  to the root (a subproject root), and the declared "roots".
    WHY:          spec STD-002 G10b-06: on a real monorepo most misses were paths written from a subproject root;
                  pages outside that subproject need it declared (Q51b), never guessed.
    RUNS WHEN:    _locate().
    PARAMS:       rel: path after aliases; ctx: see _resolve() ("roots" = declared subproject roots).
    RETURNS:      folders in order; only the root for a path starting with "/".
    CAUTION:      a short path (`db/schema.sql`) can match a file of another subproject that is an ancestor; the
                  page then points at a file that exists, which is what the rule promises, not more.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    root = ctx["root"]
    if rel.startswith("/"):
        return [root]
    page = ctx["dir"]
    ancestors = [page, *(p for p in page.parents if p.is_relative_to(root) and p != root)]
    return [root, *ancestors, *(root / r for r in ctx.get("roots", []))]


def _paths(line: str, ctx: Dict[str, Any]) -> Iterator[Hit]:
    """WHAT:       DOC-PATH hits for the backticked paths of one line (outside fenced code).
    WHY:          a page naming a file that does not exist sends the reader nowhere.
    RUNS WHEN:    _scan().
    PARAMS:       line: Markdown line; ctx: see _resolve().
    RETURNS:      hits.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    for span in CODE_SPAN.findall(line):
        kind, _ = _resolve(span.strip(), ctx)
        if kind != "skip":
            yield kind, "DOC-PATH", f"`{span}` does not exist"


def _commands(line: str, ctx: Dict[str, Any]) -> Iterator[Hit]:
    """WHAT:       DOC-CMD hits for `python <script>.py --flags` on one line (fenced code included).
    WHY:          a documented command that cannot run is the most common way docs lie.
    RUNS WHEN:    _scan().
    PARAMS:       line: Markdown line; ctx: see _resolve().
    RETURNS:      hits; a flag missing from the script source is a miss of the command.
    CAUTION:      the command ends at a backtick, a pipe, ";" or "&"; a flag is found as '--x' or "--x" in the
                  script source, so a flag built at run time is reported as missing.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    for m in COMMAND.finditer(line):
        kind, path = _resolve(m.group("script"), ctx)
        if kind == "skip":
            continue
        if path is None:
            yield kind, "DOC-CMD", f"`{m.group('script')}` does not exist"
            continue
        src = path.read_text(encoding="utf-8", errors="replace")
        absent = [f for f in FLAG.findall(m.group("rest")) if f"'{f}'" not in src and f'"{f}"' not in src]
        yield (("missing", "DOC-CMD", f"{m.group('script')} has no {', '.join(absent)}") if absent
               else ("checked", "DOC-CMD", ""))


@lru_cache(maxsize=None)
def _slugs(path: str) -> frozenset:
    """WHAT:       the GitHub-style anchors of the headings of a Markdown file (duplicates get -1, -2 ...).
    WHY:          a link to #anchor is broken when no heading produces it.
    RUNS WHEN:    _links().
    PARAMS:       path: Markdown file.
    RETURNS:      set of anchors.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    seen: Counter = Counter()
    out = set()
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = HEADING.match(line)
        if m:
            base = SLUG_DROP.sub("", m.group("text").strip().lower()).replace(" ", "-")
            out.add(f"{base}-{seen[base]}" if seen[base] else base)
            seen[base] += 1
    return frozenset(out)


def _links(line: str, ctx: Dict[str, Any]) -> Iterator[Hit]:
    """WHAT:       DOC-LINK hits for the Markdown links of one line (outside fenced code and code spans).
    WHY:          a broken link or anchor hides the page it was meant to show.
    RUNS WHEN:    _scan().
    PARAMS:       line: Markdown line; ctx: see _resolve() plus "md" (the file being read).
    RETURNS:      hits; web and mail links are skipped.
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    for m in LINK.finditer(CODE_SPAN.sub("", line)):
        target = m.group("target")
        if SCHEME.match(target) or target.startswith("//"):
            continue
        file_part, _, anchor = target.partition("#")
        kind, path = ("checked", ctx["md"]) if not file_part else _locate(file_part, ctx)
        if kind != "checked" or path is None:
            yield kind, "DOC-LINK", f"link target {target!r} does not exist"
        elif anchor and path.suffix == ".md" and anchor.lower() not in _slugs(str(path)):
            yield "missing", "DOC-LINK", f"no heading makes the anchor #{anchor} in {path.name}"
        else:
            yield "checked", "DOC-LINK", ""


def _scan(md: Path, rel: str, ctx: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Counter]:
    """WHAT:       findings and counts for one Markdown file.
    WHY:          paths and links are read outside fenced code; commands everywhere.
    RUNS WHEN:    check(), per file.
    PARAMS:       md: file; rel: path relative to the root; ctx: {"root", "aliases", "external"}.
    RETURNS:      (findings, counts by kind).
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    findings: List[Dict[str, Any]] = []
    counts: Counter = Counter()
    fenced = False
    for no, line in enumerate(md.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        here = {**ctx, "dir": md.parent, "md": md, "planned": _is_planned(line)}
        hits = list(_commands(line, here)) + ([] if fenced else list(_paths(line, here)) + list(_links(line, here)))
        for kind, rule, why in hits:
            if kind == "missing":
                findings.append({"rule": rule, "file": rel, "line": no, "why": why})
            else:
                counts[kind] += 1
    return findings, counts


def check(root: Path, files: Optional[List[Path]] = None, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """WHAT:       DOC-PATH, DOC-CMD and DOC-LINK over the Markdown files of a repository.
    WHY:          one call for the CLI, the skill and the tests.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: repository root; files: Markdown files (default: all, see _markdown_files); config: see
                  load_config() (None = no aliases, nothing external).
    RETURNS:      {"verdict": PASS | BLOCK | NOT_RUN, "findings", "files", "counts"}; NOT_RUN when no Markdown file.
    TEST:         tests/test_docs_check.py::test_complete_docs_pass_and_count_what_was_not_checked
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    root = root.resolve()
    cfg = config or {}
    ctx = {"root": root, "aliases": cfg.get("aliases", {}), "external": cfg.get("external", []),
           "roots": cfg.get("roots", [])}
    mds = [p.resolve() for p in files] if files else _markdown_files(root)
    findings: List[Dict[str, Any]] = []
    counts: Counter = Counter()
    for md in mds:
        rel = md.relative_to(root).as_posix() if md.is_relative_to(root) else str(md)
        f, c = _scan(md, rel, ctx)
        findings += f
        counts += c
    verdict = "NOT_RUN" if not mds else "BLOCK" if findings else "PASS"
    return {"verdict": verdict, "findings": findings, "files": len(mds),
            "counts": {k: counts.get(k, 0) for k in COUNTED}}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check the docs of a repository and print the verdict (text, or JSON with --json).
    WHY:          run after renames and in CI so docs never name what is gone.
    RUNS WHEN:    `python tk_docs_check.py [--root .] [--config FILE] [--json] [files...]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 nothing checked (no Markdown, or a bad config).
    AFFECTS:      stdout / stderr only.
    TEST:         tests/test_docs_check.py::test_no_markdown_or_broken_config_exits_2
    CHANGED:      2026-12-08 · LilCheesy · operations role · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen docs gate")
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--config", type=Path, help=f"docs config (default {DEFAULT_CONFIG} under the root, if present)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.root, a.files or None, load_config(a.config, a.root))
    except ValueError as e:
        print(f"nothing checked: {e}", file=sys.stderr)
        return EXIT_NOT_RUN
    if r["verdict"] == "NOT_RUN":
        print(f"nothing checked: no Markdown file under {a.root}", file=sys.stderr)
        return EXIT_NOT_RUN
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}:{f['line']}: {f['why']}")
        c = r["counts"]
        print(f"{r['verdict']} | files {r['files']} | checked {c['checked']} | not checked: planned {c['planned']}, "
              f"external {c['external']}, template {c['template']}")
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
