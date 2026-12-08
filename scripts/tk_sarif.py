#!/usr/bin/env python3
"""SARIF 2.1.0 export: the three Trust Kitchen result sources in one file that code-scanning tools can read.

WHAT:       Reads the JSON Trust Kitchen already prints — the code standard report (`tk_code_standard.py --json`), the
            diff scan (`tk_scan.py`), the review findings (`findings.json` of tk-review) and the criteria report of a
            change (`tk_spec_check.py pr`) — and writes one SARIF 2.1.0 log with one run per source. Rules carry their algorithm, CWE tags and, where a matching CodeQL query
            exists, its security-severity; evidence chains become code flows; accepted tk-allow exceptions become
            suppressed results; engine errors and unchecked files make the run "not successful".
WHY:        Code standard spec STD-002 G3 (approved 07/12/2026): results must show up in code-scanning views and be
            usable as evidence by other tools, in the standard format instead of a Trust Kitchen-only JSON.
RUNS WHEN:  `python scripts/tk_sarif.py --standard report.json [--scan scan.json] [--review findings.json]
            [--spec criteria.json] -o out.sarif`,
            after the checkers ran (CI step or by hand). Exit 0 written · 2 no input, unreadable or malformed input
            (nothing written).
AFFECTS:    Writes the output file only (through a temporary file, so a failed run never leaves half a file).
CAUTION:    The code standard report drops findings covered by a valid tk-allow; their suppressed results are placed
            on the tk-allow comment line (the finding is on that line or the next). Valid tk-allow comments that the
            engine reported as covering nothing (rule W) get no suppressed result. security-severity numbers are
            CodeQL's (read at commit 244584034808), not Trust Kitchen's own measurement; review findings get none.
            Model-made review findings keep their skill name in properties.source — they are not proofs.
            Spec run: only problems (error) and code without a test (note) become results; statuses are counted
            in run properties; a spec the change names but the repo lacks makes the run "not successful".
CHANGED:    2026-12-07 · LilCheesy · code standard SARIF export · new
            2026-12-07 · LilCheesy · PR vs spec criteria · spec run (spec STD-002 G5, owner decision Q12)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tk_review_engine import engine  # noqa: E402
from tk_review_engine.config import DEFAULT_CONFIG  # noqa: E402

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
HOME = "https://github.com/LilCheesy/Trust-Kitchen"
BASE = "%SRCROOT%"
FINGERPRINT = "tkFinding/v1"
EXIT_OK, EXIT_INPUT = 0, 2
MIN_CONFIDENCE = 3  # below this a scan / review finding is unproven: one level lower (same bar as merge_gate)
# security-severity of the CodeQL Python query that matches each rule (github/codeql@244584034808,
# python/ql/src/Security/**.ql `@security-severity`; S15 from experimental/Security/CWE-338). Rules without a
# matching query (S19's query has no number) get none — spec STD-002 G3, owner decision Q7.
SECURITY_SEVERITY = {
    "C9": "9.8",    # py/hardcoded-credentials
    "S3": "8.8",    # py/sql-injection
    "S5": "9.8",    # py/command-line-injection
    "S5P": "7.5",   # py/path-injection
    "S6": "7.5",    # py/clear-text-logging-sensitive-data
    "S8": "5.4",    # py/stack-trace-exposure
    "S11": "9.8",   # py/unsafe-deserialization
    "S12": "9.3",   # py/code-injection
    "S13": "7.5",   # py/request-without-cert-validation
    "S14": "7.5",   # py/weak-sensitive-data-hashing, py/weak-cryptographic-algorithm
    "S15": "7.8",   # py/insecure-randomness (experimental)
    "S16": "9.1",   # py/full-ssrf, py/partial-ssrf
    "S17": "6.1",   # py/url-redirection
    "S18": "9.1",   # py/xxe (py/xml-bomb 7.5)
    "S20": "7.8",   # py/jinja2/autoescape-false, py/reflective-xss
    "S21": "7.5",   # py/tarslip
    "S22": "7.0",   # py/insecure-temporary-file
}
STANDARD_LEVEL = {("BLOCK", "SURE"): "error", ("BLOCK", "SUSPECT"): "warning", ("WARN", "SURE"): "warning",
                  ("WARN", "SUSPECT"): "note"}
FINDING_LEVEL = {"BLOCKER": "error", "MAJOR": "warning", "MINOR": "note", "NIT": "note"}
LOWER = {"error": "warning", "warning": "note", "note": "note"}
# spec run rules (spec STD-002 G5): id -> (level, short, full)
SPEC_RULES = {
    "spec/ticked-without-test": ("error", "Criterion ticked without a test",
                                 "The change ticks an acceptance criterion that no test file carries a tag for."),
    "spec/unknown-criterion": ("error", "Tag points at a missing criterion",
                               "A tag added by the change names a criterion the spec does not have."),
    "spec/code-without-test": ("note", "Criterion changed without a test",
                               "The change touches code tagged with the criterion but no test tagged with it."),
}


def _digest(*parts: str) -> str:
    """WHAT:       sha256 hex of the parts joined by NUL.
    WHY:          fingerprints must not depend on line numbers (spec G3: "vân tay giữ nguyên khi chỉ dời dòng").
    RUNS WHEN:    every result.
    PARAMS:       parts: texts to hash.
    RETURNS:      64 hex characters.
    TEST:         tests/test_sarif.py::test_fingerprint_survives_a_line_shift_and_differs_by_code
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def _location(file: str, line: int, message: Optional[str] = None) -> Dict[str, Any]:
    """WHAT:       a SARIF location: path relative to the repo root, region only for a real line.
    WHY:          line 0 means "the whole file" in Trust Kitchen; SARIF lines start at 1 (OASIS 3.30.5).
    RUNS WHEN:    results and code-flow steps.
    PARAMS:       file: repo-relative path; line: 1-based line or 0; message: step text or None.
    RETURNS:      location dict.
    TEST:         tests/test_sarif.py::test_single_step_evidence_has_no_code_flow_and_whole_file_has_no_region
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    phys: Dict[str, Any] = {"artifactLocation": {"uri": file, "uriBaseId": BASE}}
    if line > 0:
        phys["region"] = {"startLine": line}
    loc: Dict[str, Any] = {"physicalLocation": phys}
    if message:
        loc["message"] = {"text": message}
    return loc


def _cwe_tags(standard: str) -> List[str]:
    """WHAT:       `external/cwe/cwe-NNN` tags for every CWE id named in a rule's standard text.
    WHY:          the tag form code-scanning tools filter on (spec G3 table "tags").
    RUNS WHEN:    building rule descriptors.
    PARAMS:       standard: the rule's `standard` attribute.
    RETURNS:      tags, CWE number zero-padded to three digits.
    TEST:         tests/test_sarif.py::test_rule_metadata_security_severity_and_cwe_tags
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    return [f"external/cwe/cwe-{int(n):03d}" for n in re.findall(r"CWE-(\d+)", standard)]


def _asvs_tags(ids: List[str]) -> List[str]:
    """WHAT:       `external/asvs/v5.0.0-x.y.z` tags for OWASP ASVS requirement ids.
    WHY:          spec STD-002 G7-04: the same `external/<standard>/<id>` tag form as CWE, so code-scanning views can
                  filter by verification requirement.
    RUNS WHEN:    _standard_rule(), _finding_tags().
    PARAMS:       ids: ASVS ids in the cited form.
    RETURNS:      tags.
    TEST:         tests/test_standards_map.py::test_sarif_tags_for_engine_rules_and_findings
    CHANGED:      2026-12-08 · LilCheesy · CWE and ASVS ids · new"""
    return [f"external/asvs/{a}" for a in ids]


def _finding_tags(f: Dict[str, Any]) -> List[str]:
    """WHAT:       CWE then ASVS tags of one tk_scan / review finding (optional `cwe` / `asvs` fields).
    WHY:          spec STD-002 G7-04 (owner decision Q30): findings outside the engine carry ids too.
    RUNS WHEN:    finding_run().
    PARAMS:       f: finding (schema/finding.schema.json).
    RETURNS:      tags; empty when the finding names no id.
    TEST:         tests/test_standards_map.py::test_sarif_tags_for_engine_rules_and_findings
    CHANGED:      2026-12-08 · LilCheesy · CWE and ASVS ids · new"""
    return _cwe_tags(" ".join(f.get("cwe") or [])) + _asvs_tags(list(f.get("asvs") or []))


class _Rules:
    """WHAT:       the rule descriptor list of one run, with index lookup (ruleIndex must point into it).
    WHY:          GitHub requires every result's rule in tool.driver.rules with id and three description texts.
    RUNS WHEN:    once per run.
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""

    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []
        self.index: Dict[str, int] = {}

    def add(self, rule_id: str, short: str, full: str, help_text: str, tags: List[str],
            severity: Optional[str] = None) -> int:
        """WHAT:       registers a rule once and returns its index.
        WHY:          results refer to rules by id and index (OASIS 3.27.5 / 3.27.6).
        RUNS WHEN:    per result, before the result is built.
        PARAMS:       rule_id: id; short, full, help_text: description texts (empty text falls back to the id);
                      tags: properties.tags; severity: security-severity text or None.
        RETURNS:      the index in self.items.
        AFFECTS:      self.items, self.index.
        TEST:         tests/test_sarif.py::test_log_and_rules_have_every_field_github_requires
        CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
        if rule_id not in self.index:
            props: Dict[str, Any] = {"tags": tags}
            if severity:
                props["security-severity"] = severity
            self.index[rule_id] = len(self.items)
            self.items.append({"id": rule_id, "shortDescription": {"text": short or rule_id},
                               "fullDescription": {"text": full or short or rule_id},
                               "help": {"text": help_text or full or rule_id}, "properties": props})
        return self.index[rule_id]


def _standard_rules() -> Dict[str, Any]:
    """WHAT:       every code standard rule object by id (default config, so switched-off rules still describe).
    WHY:          the report has rule ids only; titles, algorithms and CWE ids live on the rule classes.
    RUNS WHEN:    once per standard run.
    RETURNS:      {id: rule instance}.
    TEST:         tests/test_sarif.py::test_rule_metadata_security_severity_and_cwe_tags
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    file_rules, change_rules = engine.all_rules(DEFAULT_CONFIG)
    return {r.id: r for r in file_rules + change_rules}


def _standard_rule(rules: _Rules, known: Dict[str, Any], rule_id: str) -> int:
    """WHAT:       the descriptor index of a code standard rule (rule W and unknown ids get a plain descriptor).
    WHY:          GitHub needs a descriptor for every result (spec G3-02).
    RUNS WHEN:    per standard result.
    PARAMS:       rules: the run's descriptors; known: _standard_rules(); rule_id: id from the report.
    RETURNS:      index.
    AFFECTS:      rules.
    TEST:         tests/test_sarif.py::test_rule_metadata_security_severity_and_cwe_tags,
                  tests/test_standards_map.py::test_sarif_tags_for_engine_rules_and_findings
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: ASVS tags (spec STD-002 G7)"""
    r = known.get(rule_id)
    if r is None:
        return rules.add(rule_id, f"{rule_id}: tk-allow exception check" if rule_id == "W" else rule_id, "", "", [])
    cwe = _cwe_tags(r.standard)
    sev = SECURITY_SEVERITY.get(rule_id)
    tags = (["security"] if r.group == "S" or cwe or sev else []) + cwe + _asvs_tags(list(r.asvs)) + [f"group-{r.group}"]
    full = f"{r.title}. Algorithm: {r.algorithm}." + (f" Standard: {r.standard}." if r.standard else "")
    help_text = (f"{full} Each result says why it is wrong and how to fix it. Every rule with its algorithm: "
                 "python scripts/tk_code_standard.py --list-rules")
    return rules.add(rule_id, r.title, full, help_text, tags, sev)


def _code_flow(evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """WHAT:       one code flow from a data-flow evidence chain (has a SOURCE and a SINK step), steps in order;
                  [] for any other evidence (one step, or DECL → MISSING of the comment rules).
    WHY:          the SOURCE → lines → SINK proof must stay readable in code-scanning views (spec G3-04); a
                  "declaration → missing part" pair is not a path and would show as a misleading one.
    RUNS WHEN:    per standard result.
    PARAMS:       evidence: the finding's evidence list.
    RETURNS:      codeFlows value or [].
    TEST:         tests/test_sarif.py::test_two_step_evidence_without_source_is_not_a_code_flow
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    roles = {e["role"] for e in evidence}
    if len(evidence) < 2 or not {"SOURCE", "SINK"} <= roles:
        return []
    steps = [{"location": _location(e["file"], e["line"], f"{e['role']}: {e['code']}")} for e in evidence]
    return [{"threadFlows": [{"locations": steps}]}]


def _standard_result(f: Dict[str, Any], idx: int) -> Dict[str, Any]:
    """WHAT:       one SARIF result from one code standard finding.
    WHY:          spec G3 table: level by severity + certainty, message = why + fix, fingerprint without line.
    RUNS WHEN:    per finding of the standard report.
    PARAMS:       f: finding dict; idx: its rule's descriptor index.
    RETURNS:      result dict.
    TEST:         tests/test_sarif.py::test_standard_levels_follow_severity_and_certainty
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    breaks = f" Breaks on: {f['counterexample']}." if f.get("counterexample") else ""
    code = f["evidence"][-1]["code"].strip() if f["evidence"] else ""
    res: Dict[str, Any] = {
        "ruleId": f["rule_id"], "ruleIndex": idx, "level": STANDARD_LEVEL[(f["severity"], f["certainty"])],
        "message": {"text": f"{f['why']}{breaks} Fix: {f['fix']}"},
        "locations": [_location(f["file"], f["line"])],
        "partialFingerprints": {FINGERPRINT: _digest(f["rule_id"], f["file"], code)},
        "properties": {"severity": f["severity"], "certainty": f["certainty"], "ruleVersion": f["rule_version"]}}
    flow = _code_flow(f["evidence"])
    if flow:
        res["codeFlows"] = flow
    return res


def _waived_results(report: Dict[str, Any], rules: _Rules, known: Dict[str, Any]) -> List[Dict[str, Any]]:
    """WHAT:       a suppressed result for each accepted tk-allow that covered a finding.
    WHY:          spec G3 table "tk-allow": an accepted exception stays visible as suppressed, never silently gone.
    RUNS WHEN:    per standard run.
    PARAMS:       report: the standard report; rules: the run's descriptors; known: _standard_rules().
    RETURNS:      result dicts.
    AFFECTS:      rules.
    CAUTION:      placed on the tk-allow line (the report no longer has the covered finding); stale ones are those
                  the engine reported as rule W "covers no finding" on the same line.
    TEST:         tests/test_sarif.py::test_valid_waiver_becomes_suppressed_result_refused_and_stale_do_not
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    stale = {(f["file"], f["line"]) for f in report["findings"] if f["rule_id"] == "W" and "covers no finding" in f["why"]}
    out = []
    for w in (w for w in report["waivers"] if w["valid"] and (w["file"], w["line"]) not in stale):
        idx = _standard_rule(rules, known, w["rule"])
        out.append({"ruleId": w["rule"], "ruleIndex": idx, "level": "note",
                     "message": {"text": f"Finding of {w['rule']} accepted by an exception: tk-allow: {w['text']}"},
                     "locations": [_location(w["file"], w["line"])],
                     "partialFingerprints": {FINGERPRINT: _digest(w["rule"], w["file"], w["text"])},
                     "suppressions": [{"kind": "inSource", "status": "accepted", "justification": w["text"]}]})
    return out


def _invocation(report: Dict[str, Any]) -> Dict[str, Any]:
    """WHAT:       the invocation of a standard run: successful only with no engine error and no unchecked file.
    WHY:          a run that could not check everything must never read as clean (spec G3-06, A0 "PARTIAL").
    RUNS WHEN:    per standard run.
    PARAMS:       report: the standard report.
    RETURNS:      invocation dict.
    TEST:         tests/test_sarif.py::test_engine_error_or_unchecked_file_is_not_a_clean_run
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    notes = [{"level": "error", "message": {"text": f"engine error: {e}"}} for e in report["engine_errors"]]
    notes += [{"level": "warning", "message": {"text": f"not checked: {p}"}} for p in report["coverage"]["unchecked"]]
    return {"executionSuccessful": not notes, "toolExecutionNotifications": notes}


def _driver(name: str, version: str, rules: _Rules) -> Dict[str, Any]:
    """WHAT:       the tool.driver object of a run.
    WHY:          GitHub requires driver name and rules (spec G3-02).
    RUNS WHEN:    per run.
    PARAMS:       name: tool name; version: tool version; rules: the run's descriptors.
    RETURNS:      tool dict.
    TEST:         tests/test_sarif.py::test_log_and_rules_have_every_field_github_requires
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    return {"driver": {"name": name, "version": version, "informationUri": HOME, "rules": rules.items}}


def standard_run(report: Dict[str, Any]) -> Dict[str, Any]:
    """WHAT:       the SARIF run of a code standard report.
    WHY:          source 1 of spec G3 (owner decision Q5: all three sources).
    RUNS WHEN:    to_sarif() with a standard report.
    PARAMS:       report: dict printed by `tk_code_standard.py --json`.
    RETURNS:      run dict.
    RAISES:       KeyError on a report without the expected keys (caught by main as bad input).
    TEST:         tests/test_sarif.py::test_standard_levels_follow_severity_and_certainty
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    rules, known = _Rules(), _standard_rules()
    results = [_standard_result(f, _standard_rule(rules, known, f["rule_id"])) for f in report["findings"]]
    results += _waived_results(report, rules, known)
    rs = report["ruleset"]
    return {"tool": _driver("Trust Kitchen code standard", rs["engine"], rules),
            "automationDetails": {"id": "trust-kitchen/standard/"}, "originalUriBaseIds": {BASE: {"description": {
                "text": "repository root"}}},
            "invocations": [_invocation(report)], "results": results,
            "properties": {"verdict": report["verdict"], "reason": report["reason"], "rulesetHash": rs["hash"],
                           "rules": rs["rules"], "runDate": rs["today"]}}


def _finding_level(f: Dict[str, Any]) -> str:
    """WHAT:       SARIF level of a scan / review finding: by severity, one step lower when confidence < 3.
    WHY:          spec G3 table (owner decision 07/12): unproven findings never look like proven errors
                  (same bar as merge_gate).
    RUNS WHEN:    per scan / review finding.
    PARAMS:       f: finding in schema/finding.schema.json shape.
    RETURNS:      error | warning | note.
    TEST:         tests/test_sarif.py::test_scan_and_review_levels_with_confidence_step_down
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    level = FINDING_LEVEL[f["severity"]]
    conf = f.get("confidence")
    proven = isinstance(conf, int) and not isinstance(conf, bool) and conf >= MIN_CONFIDENCE
    return level if proven else LOWER[level]


def finding_run(data: Dict[str, Any], kind: str, name: str) -> Dict[str, Any]:
    """WHAT:       the SARIF run of tk_scan output or tk-review findings (schema/finding.schema.json items).
    WHY:          sources 2 and 3 of spec G3; rule id = category/rule, descriptor names the producing skill.
    RUNS WHEN:    to_sarif() with scan or review data.
    PARAMS:       data: {"findings": [...], ...}; kind: "scan" | "review"; name: tool name.
    RETURNS:      run dict.
    RAISES:       KeyError / TypeError on malformed findings (caught by main as bad input).
    TEST:         tests/test_sarif.py::test_review_rule_names_category_and_skill,
                  tests/test_standards_map.py::test_sarif_tags_for_engine_rules_and_findings
    CAUTION:      one rule (e.g. tk_scan dangerous_call) can carry different ids per result: each result keeps its
                  own tags, and the rule's tags are the union of its results' tags.
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: finding ids as tags (spec STD-002 G7)"""
    rules, results = _Rules(), []
    for f in data["findings"]:
        rid, source = f"{f['category']}/{f['rule']}", f.get("source") or kind
        short = f"{f['category']} · {f['rule']}"
        idx = rules.add(rid, short, f"{short} (Trust Kitchen {kind} finding)",
                        f"{short}: reported by {source}; each result says why and the smallest fix.",
                        ["security"] if f["category"] == "security" else [f["category"]])
        ids = _finding_tags(f)
        rule_tags = rules.items[idx]["properties"]["tags"]
        rule_tags.extend(t for t in ids if t not in rule_tags)  # union over the rule's results
        props: Dict[str, Any] = {"severity": f["severity"], "confidence": f.get("confidence"), "source": source}
        if ids:
            props["tags"] = ids
        results.append({"ruleId": rid, "ruleIndex": idx, "level": _finding_level(f),
                        "message": {"text": f"{f['why']} Evidence: {f['evidence']} Fix: {f['fix']}"},
                        "locations": [_location(f["file"], int(f["line"]))],
                        "partialFingerprints": {FINGERPRINT: _digest(rid, f["file"], str(f["evidence"]))},
                        "properties": props})
    extra = {k: data[k] for k in ("areas", "stats") if k in data}
    return {"tool": _driver(name, "1", rules), "automationDetails": {"id": f"trust-kitchen/{kind}/"},
            "originalUriBaseIds": {BASE: {"description": {"text": "repository root"}}},
            "invocations": [{"executionSuccessful": True}], "results": results, "properties": extra}


def _spec_result(rules: _Rules, rid: str, file: str, line: int, text: str, key: str) -> Dict[str, Any]:
    """WHAT:       one spec-run result for rule `rid` at file:line.
    WHY:          spec STD-002 G5-07.
    RUNS WHEN:    spec_run(), per problem / code-only criterion.
    PARAMS:       rules: the run's descriptors; rid: key of SPEC_RULES; file: repo-relative path; line: 1-based
                  line; text: message; key: stable text for the fingerprint (spec#criterion).
    RETURNS:      result dict.
    TEST:         tests/test_sarif.py::test_spec_run_levels_places_and_unchecked_specs
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    level, short, full = SPEC_RULES[rid]
    idx = rules.add(rid, short, full, f"{full} Tag the test (`@spec: SPEC-...#AC-nn`) or fix the tag.", ["spec"])
    return {"ruleId": rid, "ruleIndex": idx, "level": level, "message": {"text": text},
            "locations": [_location(file, line)], "partialFingerprints": {FINGERPRINT: _digest(rid, file, key)}}


def spec_run(report: Dict[str, Any]) -> Dict[str, Any]:
    """WHAT:       the SARIF run of a `tk_spec_check.py pr` report: ticked-without-test and new wrong tags as errors,
                  code changed without a test as notes; statuses counted in properties.
    WHY:          spec STD-002 G5-07 (owner decision Q12); untouched criteria are not results (Q10: not an error).
    RUNS WHEN:    to_sarif() with a spec report.
    PARAMS:       report: dict printed by `tk_spec_check.py pr`.
    RETURNS:      run dict; executionSuccessful false when anything was not checked (spec missing, git failed).
    RAISES:       KeyError on a report without the expected keys (caught by main as bad input).
    TEST:         tests/test_sarif.py::test_spec_run_levels_places_and_unchecked_specs
    CHANGED:      2026-12-07 · LilCheesy · PR vs spec criteria · new"""
    rules, results, statuses = _Rules(), [], Counter()
    for s in report["specs"]:
        for c in s["criteria"]:
            statuses[c["status"]] += 1
            key = f"{s['spec']}#{c['id']}"
            if "TICKED_NO_TEST" in c["problems"]:
                results.append(_spec_result(rules, "spec/ticked-without-test", s["path"], c["line"],
                                            f"{key} is ticked in this change but no test file carries its tag.", key))
            if c["status"] == "CODE_ONLY":
                places = ", ".join(f"{e['file']}:{e['line']}" for e in c["code"])
                results.append(_spec_result(rules, "spec/code-without-test", s["path"], c["line"],
                                            f"{key}: code changed ({places}) without a tagged test.", key))
        for t in s["unknown_tags"]:
            if t["in_pr"]:
                results.append(_spec_result(rules, "spec/unknown-criterion", t["file"], t["line"],
                                            f"Tag {s['spec']}#{t['id']} names a criterion the spec does not have.",
                                            f"{s['spec']}#{t['id']}"))
    notes = [{"level": "error", "message": {"text": f"not checked: {u}"}} for u in report["unchecked"]]
    return {"tool": _driver("Trust Kitchen spec criteria", "1", rules), "automationDetails": {"id": "trust-kitchen/spec/"},
            "originalUriBaseIds": {BASE: {"description": {"text": "repository root"}}},
            "invocations": [{"executionSuccessful": not notes, "toolExecutionNotifications": notes}],
            "results": results, "properties": {"statuses": dict(statuses), "exitCode": report["exit_code"],
                                               "testsPass": "needs CI or a person"}}


def to_sarif(standard: Optional[Dict[str, Any]] = None, scan: Optional[Dict[str, Any]] = None,
             review: Optional[Dict[str, Any]] = None, spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """WHAT:       one SARIF 2.1.0 log with a run per given source, in the order standard, scan, review, spec.
    WHY:          spec STD-002 G3.
    RUNS WHEN:    main(); tests.
    PARAMS:       standard: code standard report; scan: tk_scan output; review: tk-review findings.json;
                  spec: tk_spec_check.py pr report (any may be None).
    RETURNS:      the log dict.
    TEST:         tests/test_sarif.py::test_log_and_rules_have_every_field_github_requires
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new
                  2026-12-07 · LilCheesy · PR vs spec criteria · spec run"""
    runs = [standard_run(standard)] if standard is not None else []
    runs += [finding_run(scan, "scan", "Trust Kitchen diff scan")] if scan is not None else []
    runs += [finding_run(review, "review", "Trust Kitchen review")] if review is not None else []
    runs += [spec_run(spec)] if spec is not None else []
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": runs}


def _load(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """WHAT:       the JSON object in a file, None when no path is given.
    WHY:          inputs are optional per source.
    RUNS WHEN:    main().
    PARAMS:       path: file path or None.
    RETURNS:      dict or None.
    RAISES:       OSError (missing / unreadable), ValueError (not JSON or not an object).
    TEST:         tests/test_sarif.py::test_cli_refuses_missing_or_bad_input
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    if path is None:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def _write(path: str, log: Dict[str, Any]) -> None:
    """WHAT:       writes the log through a temporary file in the same folder, then renames it into place.
    WHY:          a crash must never leave a half-written SARIF that a later step uploads as "the result".
    RUNS WHEN:    main(), after the log is built.
    PARAMS:       path: output file; log: SARIF dict.
    AFFECTS:      creates or replaces `path`.
    RAISES:       OSError when the folder is not writable.
    TEST:         tests/test_sarif.py::test_cli_writes_one_run_per_given_source
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    out = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=".tk_sarif.", dir=str(out.parent or Path(".")))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(log, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    """WHAT:       command-line options.
    WHY:          one optional input per source, one required output (spec G3 design).
    RUNS WHEN:    main().
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      parsed namespace.
    TEST:         tests/test_sarif.py::test_cli_writes_one_run_per_given_source
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen results → SARIF 2.1.0")
    ap.add_argument("--standard", help="report of tk_code_standard.py --json")
    ap.add_argument("--scan", help="output of tk_scan.py")
    ap.add_argument("--review", help="findings.json of tk-review ({\"findings\": [...]})")
    ap.add_argument("--spec", help="report of tk_spec_check.py pr")  # CHANGED 2026-12-07: spec run (G5)
    ap.add_argument("-o", "--output", required=True, help="SARIF file to write")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       reads the given sources, writes the SARIF log, returns the exit code.
    WHY:          the CLI contract (module docstring): no input or bad input writes nothing and exits 2.
    RUNS WHEN:    `python scripts/tk_sarif.py ...`.
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      0 written · 2 no / unreadable / malformed input.
    AFFECTS:      the output file.
    RAISES:       nothing to the caller: ValueError (no source) and bad input are caught and become exit 2.
    TEST:         tests/test_sarif.py::test_cli_refuses_missing_or_bad_input
    CHANGED:      2026-12-07 · LilCheesy · code standard SARIF export · new"""
    a = parse_args(argv)
    try:
        sources: Tuple[Optional[Dict[str, Any]], ...] = (_load(a.standard), _load(a.scan), _load(a.review),
                                                         _load(a.spec))  # CHANGED 2026-12-07: spec run (G5)
        if all(s is None for s in sources):
            raise ValueError("give at least one of --standard, --scan, --review, --spec")
        log = to_sarif(*sources)
    except (OSError, ValueError, KeyError, TypeError) as e:  # bad input = nothing written, caller sees exit 2
        print(f"tk_sarif: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_INPUT
    _write(a.output, log)
    print(f"tk_sarif: wrote {a.output} ({sum(len(r['results']) for r in log['runs'])} results, "
          f"{len(log['runs'])} runs)")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
