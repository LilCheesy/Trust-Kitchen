"""Human-readable report: verdict, decision path, then every finding with its evidence chain, why and fix.

WHAT:       Turns the report dict from engine.review() into the text format of spec A6. Text is filled from the
            evidence only — no model writes any of it.
WHY:        Code standard spec A6: "vì sao sai" must be readable by a person in seconds, and match the JSON exactly.
RUNS WHEN:  scripts/tk_code_standard.py without --json.
AFFECTS:    Nothing on disk.
CAUTION:    Secrets never reach here unmasked: rules mask them in evidence.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

from typing import Any, Dict, List

ICON = {"PASS": "PASS", "NEEDS_HUMAN": "NEEDS HUMAN", "BLOCK": "BLOCK"}


def to_text(report: Dict[str, Any]) -> str:
    """WHAT:       the full text report.
    WHY:          spec A6 format, one finding per paragraph.
    RUNS WHEN:    CLI.
    PARAMS:       report: dict from engine.review().
    RETURNS:      text ending with a newline.
    TEST:         tests/test_code_standard.py::test_report_text_shows_path_evidence_and_fix
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    out: List[str] = [f"Verdict: {ICON[report['verdict']]} / {report['reason']}"]
    steps = [f"{p['node']} {'✗' if p['answer'] == 'yes' else '✓'}" + (f" ({p['detail']})" if p["detail"] else "")
             for p in report["decision_path"]]
    out.append("Decision path: " + " → ".join(steps) + f" → {report['verdict']}/{report['reason']}")
    rs = report["ruleset"]
    out.append(f"Ruleset: engine {rs['engine']} · {rs['rules']} rules · hash {rs['hash']} · run {rs['today']}")
    cov = report["coverage"]
    out.append(f"Coverage: {len(cov['checked'])} checked · unchecked {cov['unchecked'] or 'none'} · "
               f"excluded {len(cov['excluded'])} · deleted {len(cov['deleted'])} · score {report['score']:g}")
    out += [f"ENGINE ERROR: {e}" for e in report["engine_errors"]]
    for f in report["findings"]:
        out += _finding_lines(f)
    for w in report["waivers"]:
        state = "accepted" if w["valid"] else f"REFUSED ({w['problem']})"
        out.append(f"tk-allow {w['file']}:{w['line']} {w['rule'] or '?'}: {state}")
    return "\n".join(out) + "\n"


def _finding_lines(f: Dict[str, Any]) -> List[str]:
    """WHAT:       one finding as text: header, evidence chain, why, counterexample, fix.
    WHY:          spec A6 — the same layout for every rule, so a reader learns it once.
    RUNS WHEN:    to_text(), per finding.
    PARAMS:       f: one finding dict.
    RETURNS:      lines, starting with a blank separator line.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    lines = ["", f"{f['severity']} · {f['rule_id']} v{f['rule_version']} · {f['certainty']} · {f['file']}:{f['line']}"]
    lines += [f"  {e['step']} {e['role']:<12} {e['file']}:{e['line']}  {e['code']}" for e in f["evidence"]]
    lines.append(f"  Why wrong: {f['why']}")
    lines += [f"  Breaks on: {f['counterexample']}"] if f.get("counterexample") else []
    lines.append(f"  Fix:       {f['fix']}")
    return lines
