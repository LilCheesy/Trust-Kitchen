"""Rule engine: loads the changed files, runs every rule, applies exceptions, decides, and builds the report.

WHAT:       diff text + context → report dict {verdict, reason, exit_code, decision_path, findings, waivers, score,
            coverage, ruleset}. Pure apart from reading the changed files under ctx.root.
WHY:        Code standard spec A1: one pipeline, every step a named algorithm; the verdict only comes out of the
            decision tree. The ruleset hash makes any past report reproducible (spec A0.5, V8).
RUNS WHEN:  scripts/tk_code_standard.py, once per run; tests call review() directly.
AFFECTS:    Reads changed files under ctx.root. Writes nothing.
CAUTION:    A rule that raises is caught and reported as ENGINE_ERROR, which blocks: a broken checker never passes.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import (decision, rules_change, rules_code, rules_data, rules_doc, rules_front, rules_hygiene, rules_pr,
               rules_robust, rules_sec, rules_sec2, rules_taint, rules_text, waivers)
from .core import ChangedFile, Context, Finding, RuleBase, with_severity
from .diff_model import parse_diff

ENGINE_VERSION = "0.1.0"
CHECKED_KINDS = ("python", "yaml", "dockerfile", "docs", "data")
HASH_CHARS = 16  # short enough to read, long enough to never collide in practice


def all_rules(config: Dict[str, Any]) -> Tuple[List[RuleBase], List[RuleBase]]:
    """WHAT:       instantiates every enabled rule: (file rules, change rules).
    WHY:          spec A0.1 / A2 RuleRegistry — one list of rules, switched on / off by config.
    RUNS WHEN:    review(), `--list-rules`.
    PARAMS:       config: merged config (rules.<id>.enabled).
    RETURNS:      (file rules, change rules).
    TEST:         tests/test_code_standard.py::test_cli_list_rules
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 3a · edit: phases 1-3a rule modules
                  2026-12-03 · LilCheesy · code standard phase 3b · edit: rules_hygiene, rules_front
                  2026-12-03 · LilCheesy · code standard phase 3c · edit: rules_pr
                  2026-12-07 · LilCheesy · code standard phase 4 · edit: rules_sec2 (S11-S22)"""
    switches = config.get("rules") or {}
    on = lambda r: (switches.get(r.id) or {}).get("enabled", True)  # noqa: E731 — one-line filter
    file_rules = [r() for r in rules_doc.RULES + rules_code.RULES + rules_text.RULES + rules_sec.RULES
                  + rules_taint.RULES + rules_robust.RULES + rules_hygiene.RULES + rules_sec2.RULES]
    change_rules = [r() for r in rules_text.CHANGE_RULES + rules_data.CHANGE_RULES + rules_change.CHANGE_RULES
                    + rules_taint.CHANGE_RULES + rules_robust.CHANGE_RULES + rules_hygiene.CHANGE_RULES
                    + rules_front.CHANGE_RULES + rules_pr.CHANGE_RULES]
    return [r for r in file_rules if on(r)], [r for r in change_rules if on(r)]


def ruleset_hash(config: Dict[str, Any]) -> str:
    """WHAT:       sha256 of the engine's source files and the merged config.
    WHY:          spec V8 — a report names the exact rules and settings that produced it.
    RUNS WHEN:    review().
    PARAMS:       config: merged config.
    RETURNS:      first 16 hex characters of the digest.
    TEST:         tests/test_code_standard.py::test_deterministic_and_order_independent
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    h = hashlib.sha256()
    for p in sorted(Path(__file__).resolve().parent.glob("*.py")):
        h.update(p.name.encode("utf-8") + p.read_bytes().replace(b"\r\n", b"\n"))
    h.update(json.dumps(config, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    return h.hexdigest()[:HASH_CHARS]


def load_files(diff_text: str, root: Path, config: Dict[str, Any]) -> Tuple[List[ChangedFile], Dict[str, List[str]]]:
    """WHAT:       parses the diff and reads each changed file's new text (Python files are also parsed).
    WHY:          rules need the whole file to understand the added lines (spec A2 SourceIndex).
    RUNS WHEN:    review().
    PARAMS:       diff_text: unified diff; root: repo root holding the new versions; config: exclude globs.
    RETURNS:      (files to check, coverage {"excluded", "deleted", "unchecked"} path lists).
    CAUTION:      A changed file that is missing on disk is "unchecked", never skipped silently.
    TEST:         tests/test_code_standard.py::test_leaf_partial_for_unsupported_file
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    cov: Dict[str, List[str]] = {"excluded": [], "deleted": [], "unchecked": []}
    files: List[ChangedFile] = []
    for d in parse_diff(diff_text):
        if any(fnmatch.fnmatch(d.path, g) for g in config["exclude"]):
            cov["excluded"].append(d.path)
            continue
        if d.status == "deleted":
            cov["deleted"].append(d.path)
            continue
        f = ChangedFile(d.path, d.status, d.added, d.removed)
        p = root / d.path
        if d.status == "binary" or not p.is_file():
            cov["unchecked"].append(d.path)
            continue
        f.text = p.read_text(encoding="utf-8", errors="replace")
        f.lines = f.text.splitlines()
        if f.kind == "python":
            _parse(f)
        if f.kind not in CHECKED_KINDS:
            cov["unchecked"].append(d.path)
        files.append(f)
    return files, cov


def _parse(f: ChangedFile) -> None:
    """WHAT:       sets f.tree, or f.parse_error when the file does not parse.
    WHY:          a syntax error is a finding (E-PARSE), not a crash.
    RUNS WHEN:    load_files() for Python files.
    PARAMS:       f: the file (changed in place).
    AFFECTS:      f.tree, f.parse_error.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    try:
        f.tree = ast.parse(f.text or "", filename=f.path)
    except SyntaxError as e:  # reported by rule E-PARSE with the line
        f.parse_error = f"line {e.lineno}: {e.msg}"


def _run_rules(files: List[ChangedFile], ctx: Context, file_rules: List[RuleBase],
               change_rules: List[RuleBase]) -> Tuple[List[Finding], List[str]]:
    """WHAT:       runs every applicable rule; a rule that raises becomes an engine error, not a crash.
    WHY:          spec A4.1 N0 — the error is a fact the decision tree sees first.
    RUNS WHEN:    review().
    PARAMS:       files: changed files; ctx: run context; file_rules: enabled per-file rules;
                  change_rules: enabled whole-change rules.
    RETURNS:      (findings, engine errors as "RULE: Type: message").
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    findings: List[Finding] = []
    errors: List[str] = []
    jobs = [(r, f) for f in files for r in file_rules if r.applies(f, ctx)] + [(r, None) for r in change_rules]
    for rule, f in jobs:
        try:
            findings += rule.detect(f, ctx) if f is not None else rule.detect_change(ctx)
        # tk-allow: R6 — a crashing rule is recorded and blocks the verdict via node N0 (LilCheesy, until 2027-11-26)
        except Exception as e:  # any rule bug must surface as ENGINE_ERROR, never stop the other rules
            errors.append(f"{rule.id} on {f.path if f else 'change'}: {type(e).__name__}: {e}")
    return findings, errors


def _settle(findings: List[Finding], files: List[ChangedFile], rules: List[RuleBase],
            ctx: Context) -> Tuple[List[Finding], List[waivers.Waiver], List[Finding]]:
    """WHAT:       applies the repo's severity overrides, then the in-place exceptions.
    WHY:          spec "rules on / off in standard.json" + spec W; overrides first so an exception sees the final level.
    RUNS WHEN:    review(), after the rules ran.
    PARAMS:       findings: raw rule findings; files: changed files; rules: enabled rules; ctx: run context.
    RETURNS:      (remaining findings, all exceptions, rule-W findings).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    cfg = ctx.config
    overrides = {k: v["severity"] for k, v in (cfg.get("rules") or {}).items() if "severity" in v}
    findings = [with_severity(f, overrides[f.rule_id]) if f.rule_id in overrides else f for f in findings]
    known = {r.id: r.waivable and r.id not in cfg["non_waivable"] for r in rules}
    return waivers.apply(findings, files, known, ctx)


def review(diff_text: str, ctx: Context) -> Dict[str, Any]:
    """WHAT:       the whole pipeline: files → rules → severity overrides → exceptions → decision → report dict.
    WHY:          spec A1.
    RUNS WHEN:    CLI and tests.
    PARAMS:       diff_text: unified diff of the change; ctx: run context.
    RETURNS:      the report dict (see module docstring).
    AFFECTS:      sets ctx.diff_files (every parsed file of the diff) for the change rules.
    TEST:         tests/test_code_standard.py::test_good_function_passes
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 1 · edit: ctx.diff_files for N3 / T2 / D rules"""
    cfg = ctx.config
    ctx.diff_files = parse_diff(diff_text)
    files, cov = load_files(diff_text, ctx.root, cfg)
    file_rules, change_rules = all_rules(cfg)
    rules = file_rules + change_rules
    findings, errors = _run_rules(files, ctx, file_rules, change_rules)
    findings, all_waivers, waiver_findings = _settle(findings, files, rules, ctx)
    groups = {r.id: r.group for r in rules}
    groups["W"] = "W"
    facts = decision.Facts(findings, waiver_findings, errors, cov["unchecked"], [f.path for f in files],
                           cfg, groups)
    verdict, reason, path = decision.decide(facts)
    every = sorted(findings + waiver_findings, key=Finding.sort_key)
    return {
        "verdict": verdict, "reason": reason, "exit_code": decision.EXIT[verdict], "decision_path": path,
        "findings": [f.to_dict() for f in every],
        "waivers": [w.__dict__ for w in all_waivers],
        "score": decision.score(findings + waiver_findings, cfg, groups),
        "coverage": {"checked": sorted(f.path for f in files if f.path not in cov["unchecked"]), **cov},
        "engine_errors": errors,
        "ruleset": {"engine": ENGINE_VERSION, "hash": ruleset_hash(cfg), "rules": len(rules),
                    "today": ctx.today.isoformat()},
    }
