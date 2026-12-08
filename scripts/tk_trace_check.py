#!/usr/bin/env python3
"""Requirements trace gate: every requirement of a REQ file has a source and a criterion in the spec, and back.

WHAT:       Reads a REQ file written with tk-requirements (R-nn requirements with a verbatim source quote, assumptions
            graded importance x evidence, open questions Q-nn tied to R-nn) and a spec (acceptance criteria, read
            with tk_spec_check's reader), and reports every TR-* rule broken. Criteria that cite no requirement are
            listed as "untraced" (visible, not blocking).
WHY:        Code standard spec STD-002 G9 (approved 08/12/2026, owner decisions Q42-Q45: script checks for the BA
            role; "the more careful the better"). "Traceability 100 %" written in prose is not checked by anyone.
RUNS WHEN:  tk-requirements and tk-spec, before asking for approval:
            `python .trust-kitchen/scripts/tk_trace_check.py REQ-<AREA>-<nnn>.md SPEC-<AREA>-<nnn>.md [--json]`.
AFFECTS:    Reads two files. Prints the report; exit 0 PASS · 1 BLOCK · 2 nothing checked.
CAUTION:    Checks links and sources, not whether a requirement is the right one: that is the owner's call. A
            criterion cites a requirement by writing its id (R-01) anywhere in the criterion line.
TEST:       tests/test_trace_check.py
CHANGED:    2026-12-08 · LilCheesy · requirements and design roles · new
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tk_spec_check  # noqa: E402

REQ_LINE = re.compile(r"^\s*(?:[-*]\s+|\|\s*)\**`?(R-\d{2,3})\b`?\**")  # bullet or first table cell
REQ_REF = re.compile(r"\bR-\d{2,3}\b")
SOURCE = re.compile(r"source:\s*[\"“](.+?)[\"”]", re.I)
QUESTION = re.compile(r"^\s*(?:[-*]\s+|\|\s*)\**`?Q-\d{2,3}\b")
ASSUMPTION = re.compile(r"^\s*\|\s*\**`?(A-\d{2,3})\b`?\**\s*\|")
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2
QUOTE_CHARS = 80  # how much of an open question a TR-OPEN finding repeats
COL_IMPORTANCE, COL_EVIDENCE, COL_TEST = 2, 3, 4  # A-nn row cells: Id | Assumption | Importance | Evidence | Test


def _f(rule: str, where: str, why: str) -> Dict[str, str]:
    """WHAT:       one finding.
    WHY:          every rule reports the same fields so the verdict stays uniform.
    RUNS WHEN:    every rule.
    PARAMS:       rule: TR-* id; where: "REQ:line" or "SPEC:line"; why: the reason.
    RETURNS:      finding dict.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return {"rule": rule, "where": where, "why": why}


def requirements(req: str) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, str]]]:
    """WHAT:       the R-nn of a REQ file (id -> line, source quote) and TR-DUP / TR-SOURCE findings.
    WHY:          a requirement nobody can trace to words someone said is the analyst's guess.
    RUNS WHEN:    check().
    PARAMS:       req: REQ markdown.
    RETURNS:      ({id: {"line", "source"}}, findings).
    TEST:         tests/test_trace_check.py::test_each_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    found: Dict[str, Dict[str, Any]] = {}
    out: List[Dict[str, str]] = []
    for no, line in enumerate(req.splitlines(), 1):
        m = REQ_LINE.match(line)
        if not m:
            continue
        rid, src = m.group(1), SOURCE.search(line)
        if rid in found:
            out.append(_f("TR-DUP", f"REQ:{no}", f"{rid} is declared twice (first on line {found[rid]['line']})"))
            continue
        found[rid] = {"line": no, "source": src.group(1).strip() if src else ""}
        if not found[rid]["source"]:
            out.append(_f("TR-SOURCE", f"REQ:{no}", f'{rid} has no verbatim source quote (source: "...")'))
    return found, out


def open_questions(req: str) -> Dict[str, List[str]]:
    """WHAT:       requirement id -> the open question lines that name it.
    WHY:          a criterion cannot be done while the question behind its requirement is unanswered (TR-OPEN).
    RUNS WHEN:    check().
    PARAMS:       req: REQ markdown.
    RETURNS:      {R-nn: ["Q-nn ..."]}; a question is open unless its line says ANSWERED.
    TEST:         tests/test_trace_check.py::test_open_question_does_not_block_an_unticked_criterion
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out: Dict[str, List[str]] = {}
    for line in req.splitlines():
        if QUESTION.match(line) and "ANSWERED" not in line.upper():
            for rid in REQ_REF.findall(line):
                out.setdefault(rid, []).append(line.strip()[:QUOTE_CHARS])
    return out


def risky_assumptions(req: str) -> List[Dict[str, str]]:
    """WHAT:       TR-ASSUME: an assumption of high importance and low evidence with no way to test it.
    WHY:          such an assumption is the first thing to test; without a test it silently becomes a fact.
    RUNS WHEN:    check().
    PARAMS:       req: REQ markdown (assumption table: Id | Assumption | Importance | Evidence | Test).
    RETURNS:      findings.
    TEST:         tests/test_trace_check.py::test_each_fault_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out: List[Dict[str, str]] = []
    for no, line in enumerate(req.splitlines(), 1):
        m = ASSUMPTION.match(line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        cells += [""] * COL_TEST  # a short row reads as empty cells, never as an index error
        importance, evidence, test = cells[COL_IMPORTANCE], cells[COL_EVIDENCE], cells[COL_TEST]
        if importance.upper().startswith("H") and evidence.upper().startswith("L") and not test:
            out.append(_f("TR-ASSUME", f"REQ:{no}", f"{m.group(1)}: high importance, low evidence, no test"))
    return out


def _criteria(spec: str) -> List[Tuple[str, Optional[bool], int, List[str]]]:
    """WHAT:       (criterion id, ticked, line, cited requirement ids) for each criterion of the spec.
    WHY:          one criteria reader for every Trust Kitchen script (tk_spec_check), checklist or table.
    RUNS WHEN:    check().
    PARAMS:       spec: spec markdown.
    RETURNS:      list in spec order.
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    return [(ac, ticked, no, REQ_REF.findall(rest)) for ac, ticked, no, rest in tk_spec_check._criteria_lines(spec)]


def check_links(reqs: Dict[str, Dict[str, Any]], crits: List[Tuple[str, Optional[bool], int, List[str]]],
                opens: Dict[str, List[str]]) -> List[Dict[str, str]]:
    """WHAT:       TR-UNCOVERED, TR-UNKNOWN and TR-OPEN between requirements and criteria.
    WHY:          every requirement must be proven by a criterion, and a criterion must not claim a requirement
                  nobody asked for or one still in question.
    RUNS WHEN:    check().
    PARAMS:       reqs: requirements(); crits: _criteria(); opens: open_questions().
    RETURNS:      findings.
    TEST:         tests/test_trace_check.py::test_open_question_does_not_block_an_unticked_criterion
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    out: List[Dict[str, str]] = []
    cited = {rid for _, _, _, refs in crits for rid in refs}
    for rid, r in reqs.items():
        if rid not in cited:
            out.append(_f("TR-UNCOVERED", f"REQ:{r['line']}", f"{rid} has no acceptance criterion in the spec"))
    for ac, ticked, no, refs in crits:
        for rid in refs:
            if rid not in reqs:
                out.append(_f("TR-UNKNOWN", f"SPEC:{no}", f"{ac} cites {rid}, which the REQ file does not have"))
            elif ticked and rid in opens:
                out.append(_f("TR-OPEN", f"SPEC:{no}", f"{ac} is ticked but {rid} has an open question: "
                                                        f"{opens[rid][0]}"))
    return out


def check(req: str, spec: str) -> Dict[str, Any]:
    """WHAT:       every TR-* rule on one REQ + spec pair, the verdict, and the untraced criteria.
    WHY:          spec STD-002 G9-01: the script, not the analyst, says whether the trace is complete.
    RUNS WHEN:    main(); tests.
    PARAMS:       req: REQ markdown; spec: spec markdown.
    RETURNS:      {"verdict", "findings", "requirements", "criteria", "untraced"}.
    AFFECTS:      nothing.
    TEST:         tests/test_trace_check.py::test_complete_pair_passes_and_lists_untraced_criteria
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    reqs, findings = requirements(req)
    if not reqs:
        findings.append(_f("TR-EMPTY", "REQ", "no requirement (R-nn) found: nothing to trace"))
    crits = _criteria(spec)
    findings += risky_assumptions(req) + check_links(reqs, crits, open_questions(req))
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "requirements": list(reqs),
            "criteria": [c[0] for c in crits], "untraced": [ac for ac, _, _, refs in crits if not refs]}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: trace one REQ file to one spec and print the verdict (text, or JSON with --json).
    WHY:          the analyst runs it before asking for approval; CI can run it on every spec change.
    RUNS WHEN:    `python tk_trace_check.py REQ.md SPEC.md [--json]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 a file is missing or unreadable, or the REQ file has no R-nn (nothing
                  checked).
    AFFECTS:      stdout / stderr only.
    TEST:         tests/test_trace_check.py::test_missing_file_exits_2
    CHANGED:      2026-12-08 · LilCheesy · requirements and design roles · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen requirements trace gate")
    ap.add_argument("req", type=Path)
    ap.add_argument("spec", type=Path)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.req.read_text(encoding="utf-8"), a.spec.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        print(f"nothing checked: {e}", file=sys.stderr)
        return EXIT_NOT_RUN
    code = EXIT_NOT_RUN if not r["requirements"] else EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
        return code
    for f in r["findings"]:
        print(f"{f['rule']} BLOCK {f['where']}: {f['why']}")
    print(f"{r['verdict']} | requirements {len(r['requirements'])} | criteria {len(r['criteria'])} | untraced "
          f"{', '.join(r['untraced']) or 'none'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
