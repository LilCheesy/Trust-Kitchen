"""Core types of the review engine: evidence, findings, changed files, run context, the rule base class.

WHAT:       The vocabulary every rule speaks. A Finding always carries an evidence chain (file:line per step), why it
            is wrong and how to make the rule quiet, so a reader never has to trust the engine's word.
WHY:        Code standard spec A0.1-A0.2: every rule is a class with a named algorithm; every verdict is explainable.
RUNS WHEN:  Imported by every engine module and by scripts/tk_code_standard.py.
AFFECTS:    Nothing on disk.
CAUTION:    Findings are frozen and sorted, so the same input always gives the same report (A0.5).
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import ast
import datetime as dt
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

BLOCK, WARN = "BLOCK", "WARN"
SURE, SUSPECT = "SURE", "SUSPECT"
PY_EXT = (".py",)
DOC_EXT = (".md", ".txt", ".rst")
DATA_EXT = (".json", ".toml", ".ini", ".cfg", ".csv", ".lock")
YAML_EXT = (".yml", ".yaml")


@dataclass(frozen=True)
class Evidence:
    """WHAT:       one step of the chain that proves a finding, ordered from cause to effect.
    WHY:          spec A0.2 / A6 — "vì sao sai" must point at real lines, not at an opinion.
    RUNS WHEN:    built by rules inside detect().
    PARAMS:       step: 1-based order; file: repo-relative path; line: 1-based line (0 = whole file / commit);
                  code: the line as written (secrets masked); role: SOURCE | PASS_THROUGH | SINK | MISSING | DECL.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    step: int
    file: str
    line: int
    code: str
    role: str


@dataclass(frozen=True)
class Finding:
    """WHAT:       one violation of one rule, with its proof and its fix.
    WHY:          spec A3 — the unit the decision tree, the scorer and the report all work on.
    RUNS WHEN:    returned by RuleBase.detect(); read by waivers, decision and report.
    PARAMS:       rule_id / rule_version: which rule and which version judged; severity: BLOCK | WARN;
                  certainty: SURE (exact analysis) | SUSPECT (approximation, never blocks alone);
                  file, line: where to look; evidence: chain, at least one step; why: the concrete harm;
                  fix: what makes the rule quiet; counterexample: an input that breaks the code, when known.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    rule_id: str
    rule_version: str
    severity: str
    certainty: str
    file: str
    line: int
    evidence: Tuple[Evidence, ...]
    why: str
    fix: str
    counterexample: Optional[str] = None

    def sort_key(self) -> Tuple[str, int, str, str]:
        """WHAT:       stable order for reports and hashes.
        WHY:          spec A0.5 — the same input must print the same report, whatever order files came in.
        RUNS WHEN:    engine.review() before reporting.
        RETURNS:      (file, line, rule id, why).
        TEST:         tests/test_code_standard.py::test_deterministic_and_order_independent
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return (self.file, self.line, self.rule_id, self.why)

    def to_dict(self) -> Dict[str, Any]:
        """WHAT:       JSON-ready form of the finding.
        WHY:          the report and the merge gate read JSON.
        RUNS WHEN:    report.to_json().
        RETURNS:      dict with every field; evidence as a list of dicts.
        TEST:         tests/test_code_standard.py::test_cli_exit_codes_and_measure_mode
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        d = asdict(self)
        d["evidence"] = [asdict(e) for e in self.evidence]
        return d


@dataclass
class ChangedFile:
    """WHAT:       one file of the change: its added lines (new numbering), removed lines and, when present, its
                  full new text and Python syntax tree.
    WHY:          rules judge only what changed (spec AC-02) but need the whole file to understand it.
    RUNS WHEN:    built by engine.load_files() from the parsed diff.
    PARAMS:       path: repo-relative new path; status: added | modified | deleted | renamed;
                  added: {new line number: text}; removed: removed line texts; text: full new content or None.
    CAUTION:      `tree` is None when the file is not Python or does not parse; `parse_error` then says why.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    path: str
    status: str
    added: Dict[int, str]
    removed: List[str]
    text: Optional[str] = None
    tree: Optional[ast.AST] = None
    parse_error: Optional[str] = None
    lines: List[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        """WHAT:       which family of rules applies: python, yaml, dockerfile, docs, data or unsupported.
        WHY:          spec A4.2 — the file-kind tree; an unsupported kind makes coverage incomplete, never "clean".
        RUNS WHEN:    RuleBase.applies() and the coverage step of the engine.
        RETURNS:      one of the kind names above.
        TEST:         tests/test_code_standard.py::test_leaf_partial_for_unsupported_file
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        name = Path(self.path).name.lower()
        suffix = Path(self.path).suffix.lower()
        if suffix in PY_EXT:
            return "python"
        if name == "dockerfile" or name.startswith("dockerfile.") or suffix == ".dockerfile":
            return "dockerfile"
        if suffix in YAML_EXT:
            return "yaml"
        if suffix in DOC_EXT or name in ("license", "notice"):
            return "docs"
        if suffix in DATA_EXT:
            return "data"
        return "unsupported"

    @property
    def is_test(self) -> bool:
        """WHAT:       True for test files (under a tests/ folder or named test_*.py / *_test.py).
        WHY:          test files get the short comment block (spec EC-08) and the test rules.
        RUNS WHEN:    rules that treat tests differently.
        RETURNS:      bool.
        TEST:         tests/test_code_standard.py::test_test_without_assert
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        parts = Path(self.path).parts
        name = Path(self.path).name
        return "tests" in parts or name.startswith("test_") or name.endswith("_test.py")


@dataclass
class Commit:
    """WHAT:       one commit of the change, as the commit rules need it.
    WHY:          spec M1-M4 judge messages and authors, not code.
    RUNS WHEN:    built by the CLI from `git log`, or by tests.
    PARAMS:       sha: full hash; author: git author name; date: ISO date YYYY-MM-DD; subject: first line;
                  body: the rest; files: paths touched; parents: number of parents (2+ = merge commit).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    sha: str
    author: str
    date: str
    subject: str
    body: str = ""
    files: List[str] = field(default_factory=list)
    parents: int = 1


@dataclass
class Context:
    """WHAT:       everything a rule may read besides the file: config, repo root, commits, PR body, today, and
                  who changed a file when.
    WHY:          rules stay pure functions of (file, context) — spec A0.5, no clock or network inside rules.
    RUNS WHEN:    built once per run by the CLI or by tests.
    PARAMS:       root: repo root on disk; config: merged standard config; commits: commits of the change;
                  pr_body: PR description or None when not reviewing a PR; pr_mode: True when a PR is expected;
                  today: run date; author_of: path → (author name, ISO date) of the last change to that path;
                  diff_files: every file of the diff as parsed (deleted and binary ones too), set by engine.review();
                  blame: (path, first line, last line) → (author, ISO date) of the NEWEST of those lines (git blame),
                  or None — then DOC-CHANGED falls back to author_of (one date per file);
                  branch: current branch name or None (M8 / M9).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-01 · LilCheesy · code standard phase 2 · edit: diff_files for change rules; blame per block
                  2026-12-03 · LilCheesy · code standard phase 3c · edit: branch"""
    root: Path
    config: Dict[str, Any]
    commits: List[Commit] = field(default_factory=list)
    pr_body: Optional[str] = None
    pr_mode: bool = False
    today: dt.date = field(default_factory=dt.date.today)
    author_of: Optional[Callable[[str], Tuple[str, str]]] = None
    diff_files: List[Any] = field(default_factory=list)
    blame: Optional[Callable[[str, int, int], Tuple[str, str]]] = None
    branch: Optional[str] = None


class RuleBase:
    """WHAT:       base class of every rule: identity, version, severity, certainty, the algorithm it uses, and the
                  three methods applies() / detect() / make() that subclasses use.
    WHY:          spec A0.1 / A3 — a rule is an algorithm with a name and a version, testable on its own.
    RUNS WHEN:    subclassed in rules_*.py; instantiated by registry.all_rules().
    CAUTION:      detect() must be pure: no network, no clock, no randomness. Bump `version` on any logic change.
                  Subclasses may skip their own block on applies() / detect() (config inherit_doc_methods).
                  `standard` names the public standard the rule enforces (PEP 8, WCAG 2.2, CWE …); "" = project rule.
                  Security rules put their CWE id first in `standard` (tests/test_standards_map.py fails otherwise).
                  `asvs` lists OWASP ASVS 5.0.0 requirement ids in the cited form "v5.0.0-x.y.z"; () = none matches.
                  Read by tk_code_standard.py --list-rules and tk_sarif.py (tags).
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-03 · LilCheesy · code standard phase 3b · edit: `standard` attribute
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: `asvs` attribute (spec STD-002 G7)"""
    id = "BASE"
    version = "1.0.0"
    group = "C"
    severity = BLOCK
    certainty = SURE
    algorithm = "none"
    standard = ""
    asvs: Tuple[str, ...] = ()  # OWASP ASVS 5.0.0 ids, e.g. ("v5.0.0-1.2.4",)
    kinds: Tuple[str, ...] = ("python",)
    waivable = True
    title = ""

    def applies(self, f: ChangedFile, ctx: Context) -> bool:
        """WHAT:       True when this rule judges this file (by kind; subclasses may narrow).
        WHY:          spec A4.2 — which rules apply is a decision, not an accident.
        RUNS WHEN:    engine.review(), per file.
        PARAMS:       f: the changed file; ctx: the run context.
        RETURNS:      bool.
        TEST:         tests/test_code_standard.py::test_test_without_assert
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return f.kind in self.kinds

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        """WHAT:       the rule's algorithm; returns the findings for this file.
        WHY:          spec A3.
        RUNS WHEN:    engine.review(), per file where applies() is True.
        PARAMS:       f: the changed file; ctx: the run context.
        RETURNS:      list of findings (empty = rule is quiet).
        TEST:         tests/test_code_standard.py::test_leaf_engine_error
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return []

    def make(self, file: str, line: int, evidence: List[Evidence], why: str, fix: str,
             counterexample: Optional[str] = None, certainty: Optional[str] = None) -> Finding:
        """WHAT:       builds a Finding stamped with this rule's id, version, severity and certainty.
        WHY:          one place enforces that a finding always has evidence, a reason and a fix (spec AC-12).
        RUNS WHEN:    inside detect().
        PARAMS:       file: repo-relative path; line: 1-based line (0 = whole file); evidence: chain, at least one
                      step; why: harm; fix: remedy; counterexample: breaking input or None;
                      certainty: override (SUSPECT) or None for the rule's.
        RETURNS:      the frozen Finding.
        RAISES:       ValueError when evidence, why or fix is empty — a rule bug, reported as ENGINE_ERROR.
        TEST:         tests/test_code_standard.py::test_doc_rule_fires_with_evidence
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        if not evidence or not why.strip() or not fix.strip():
            raise ValueError(f"rule {self.id}: a finding needs evidence, why and fix")
        return Finding(self.id, self.version, self.severity, certainty or self.certainty, file, line,
                       tuple(evidence), why, fix, counterexample)


def chain(file: str, steps: List[Tuple[int, str, str]]) -> List[Evidence]:
    """WHAT:       an evidence chain from (line, code, role) steps, numbered 1, 2, 3 in order.
    WHY:          spec A6 — steps are ordered cause → effect; numbering by hand invites gaps and magic numbers.
    RUNS WHEN:    inside rules' detect().
    PARAMS:       file: path for every step; steps: (line, code, role) in order.
    RETURNS:      the Evidence list.
    TEST:         tests/test_code_standard.py::test_doc_rule_fires_with_evidence
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return [Evidence(no, file, line, code, role) for no, (line, code, role) in enumerate(steps, 1)]


def with_severity(f: Finding, severity: str) -> Finding:
    """WHAT:       copy of a finding with another severity (config override).
    WHY:          spec "every rule on / off and threshold in standard.json" — the repo decides, the rule stays fixed.
    RUNS WHEN:    engine.review() when config.rules.<id>.severity is set.
    PARAMS:       f: the finding; severity: BLOCK | WARN.
    RETURNS:      the new finding.
    TEST:         tests/test_code_standard.py::test_severity_override_and_disable
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return replace(f, severity=severity)
