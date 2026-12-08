#!/usr/bin/env python3
"""Review comments with a standard label chosen by the machine, and praise only from measured facts.

WHAT:       label() turns a finding's severity and confidence into a Conventional Comments style label with
            decorations (blocking / non-blocking, unproven, its category, carried); render() writes the comment
            body; praise() writes at most three praise lines from facts the tools measured: findings fixed since the
            last review, acceptance criteria with code and a test, a clean deterministic layer. The CLI reads a
            findings file or a `tk_rereview.py compare` result and prints the comments as JSON.
WHY:        Code standard spec STD-002 G4 (approved 07/12/2026): the reader of a PR must see at a glance what blocks
            and what is optional, decided by the same rule as the merge gate, not by a model's wording; praise
            teaches too, but false praise is worse than none.
RUNS WHEN:  tk-review-pr when it writes the inline comments and the summary
            (`python scripts/tk_comments.py --findings findings.json` or `--compare cmp.json`).
AFFECTS:    Reads the given JSON files and prints JSON. Exit 0 printed · 2 no input or bad input.
CAUTION:    "blocking" means exactly what merge_gate.py blocks (BLOCKER / MAJOR with confidence >= 3, confidence read
            by merge_gate.confidence). Change BLOCKING or the threshold there and these labels follow.
            Label names come from Conventional Comments (CC BY 3.0) and the Google engineering practices guide
            (CC BY 3.0); the wording here is Trust Kitchen's own (see THIRD_PARTY_NOTICES.md).
CHANGED:    2026-12-07 · LilCheesy · review comment labels · new
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from merge_gate import BLOCKING, DEFAULT_POLICY, confidence  # noqa: E402  one rule for "blocks" and "proven"

EXIT_OK, EXIT_INPUT = 0, 2
MAX_PRAISE = 3  # owner decision Q22: a few true facts, never a list that reads like flattery
SHORT_SHA = 7  # characters of a commit id shown in a carried comment
RANK = {"BLOCKER": 0, "MAJOR": 1, "MINOR": 2, "NIT": 3}  # most severe first in praise for fixes
LABEL_OF = {"MINOR": "suggestion", "NIT": "nitpick"}  # non-blocking severities; BLOCKING ones are issue / question
WHOLE_DIFF = "<diff>"  # file name tk_scan gives a finding about the whole diff (e.g. large_diff); never praised (Q25)


def label(f: Dict[str, Any]) -> Tuple[str, List[str]]:
    """WHAT:       the label and decorations of one finding (spec STD-002 G4 table).
    WHY:          owner decision Q21: proven BLOCKER / MAJOR → issue (blocking); unproven → question (non-blocking,
                  unproven); MINOR → suggestion; NIT → nitpick; category always; carried when not re-checked.
    RUNS WHEN:    render(), comments().
    PARAMS:       f: finding (schema/finding.schema.json), optionally with `status` from tk_rereview.
    RETURNS:      (label, decorations).
    RAISES:       KeyError when severity or category is missing (main turns it into exit 2).
    TEST:         tests/test_comments.py::test_every_severity_and_proof_cell_gets_its_label
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    sev = f["severity"]
    if sev in BLOCKING:
        proven = confidence(f.get("confidence")) >= DEFAULT_POLICY["min_confidence_to_block"]
        name, decos = ("issue", ["blocking"]) if proven else ("question", ["non-blocking", "unproven"])
    else:
        name, decos = LABEL_OF[sev], ["non-blocking"]
    decos.append(f["category"])
    if f.get("status") == "CARRIED":
        decos.append("carried")
    return name, decos


def render(f: Dict[str, Any]) -> str:
    """WHAT:       the body of one review comment: labelled subject line, then evidence, fix and confidence.
    WHY:          spec STD-002 G4-02; the reader needs the harm, the proof and the smallest fix in one place.
    RUNS WHEN:    comments().
    PARAMS:       f: finding.
    RETURNS:      markdown text.
    RAISES:       KeyError on a finding without why / evidence / fix.
    TEST:         tests/test_comments.py::test_carried_and_render_text,
                  tests/test_standards_map.py::test_comment_shows_the_ids_when_present
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: names the finding's CWE / ASVS ids (spec STD-002 G7)"""
    name, decos = label(f)
    text = (f"**{name} ({', '.join(decos)}):** {f['why']}\n\nEvidence: {f['evidence']} · Fix: {f['fix']} · "
            f"confidence {confidence(f.get('confidence'))}/5")
    ids = list(f.get("cwe") or []) + [f"ASVS {a}" for a in f.get("asvs") or []]  # so the reader can look it up
    if ids:
        text += " · " + " · ".join(ids)
    if f.get("status") == "CARRIED":
        text += f" · not re-checked since {str(f.get('carried_from', ''))[:SHORT_SHA]}"
    return text


def comments(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """WHAT:       one comment row per finding: file, line, label, decorations, body.
    WHY:          tk-review-pr turns these rows into inline comments and summary lines.
    RUNS WHEN:    main(); tests.
    PARAMS:       findings: findings in input order.
    RETURNS:      list of rows.
    TEST:         tests/test_comments.py::test_carried_and_render_text
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    rows = []
    for f in findings:
        name, decos = label(f)
        rows.append({"file": f["file"], "line": f["line"], "label": name, "decorations": decos, "body": render(f)})
    return rows


def _fixed_praise(fixed: List[Dict[str, Any]]) -> List[str]:
    """WHAT:       one praise line per kind of fix since the last review (category, rule, file), most severe first,
                  with a count when the same fix happened more than once; whole-diff findings are left out.
    WHY:          a fix is a measured fact (tk_rereview compare), so it can be praised without guessing.
                  Owner decision Q25: a whole-diff finding (file WHOLE_DIFF, e.g. large_diff) is "fixed + new" when
                  only its counts change, so praising it would be false. Q26: equal lines read as padding.
    RUNS WHEN:    praise().
    PARAMS:       fixed: the `fixed` list of tk_rereview compare.
    RETURNS:      praise lines.
    CAUTION:      if tk_rereview learns to match whole-diff findings (open question Q19), WHOLE_DIFF may be praised
                  again; keep the skip until then.
    TEST:         tests/test_comments.py::test_praise_comes_only_from_facts,
                  ::test_praise_skips_whole_diff_findings_and_merges_repeats
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new; skip whole diff, merge repeats (Q25, Q26)"""
    order = sorted(fixed, key=lambda x: RANK.get(x.get("severity"), len(RANK)))
    counts: Dict[Tuple[str, str, str], int] = {}  # insertion order keeps "most severe first"
    for x in order:
        if x["file"] != WHOLE_DIFF:
            k = (x["category"], x["rule"], x["file"])
            counts[k] = counts.get(k, 0) + 1
    return [f"**praise:** fixed since the last review — {f'{n} × ' if n > 1 else ''}{c}/{r} in {p}"
            for (c, r, p), n in counts.items()]


def _criteria_praise(spec: Optional[Dict[str, Any]]) -> List[str]:
    """WHAT:       one praise line per acceptance criterion this change gave both code and a test.
    WHY:          CODE+TEST is measured by tk_spec_check pr (spec STD-002 G5).
    RUNS WHEN:    praise().
    PARAMS:       spec: report of `tk_spec_check.py pr`, or None.
    RETURNS:      praise lines.
    TEST:         tests/test_comments.py::test_praise_comes_only_from_facts
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    if not spec:
        return []
    return [f"**praise:** {s['spec']}#{c['id']} has its code and a test in this change"
            for s in spec.get("specs", []) for c in s.get("criteria", []) if c.get("status") == "CODE+TEST"]


def praise(fixed: Optional[List[Dict[str, Any]]] = None, spec: Optional[Dict[str, Any]] = None,
           deterministic: Optional[str] = None) -> List[str]:
    """WHAT:       at most MAX_PRAISE praise lines: fixes first, then criteria with code + test, then a clean
                  deterministic layer; empty when no fact supports praise.
    WHY:          spec STD-002 G4-03 (owner decision Q22): praise only from facts, never invented.
    RUNS WHEN:    main(); tests.
    PARAMS:       fixed: tk_rereview `fixed` list or None; spec: tk_spec_check pr report or None;
                  deterministic: "passed" when the deterministic layer passed, anything else otherwise.
    RETURNS:      praise lines.
    TEST:         tests/test_comments.py::test_praise_comes_only_from_facts
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    lines = _fixed_praise(fixed or []) + _criteria_praise(spec)
    if deterministic == "passed":
        lines.append("**praise:** the deterministic checks (code standard, diff scan, spec check) passed")
    return lines[:MAX_PRAISE]


def _load(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """WHAT:       the JSON object in a file, None when no path is given.
    WHY:          every input is optional on its own.
    RUNS WHEN:    main().
    PARAMS:       path: file path or None.
    RETURNS:      dict or None.
    RAISES:       OSError (unreadable), ValueError (not JSON or not an object).
    TEST:         tests/test_comments.py::test_cli_reads_findings_or_a_compare, ::test_cli_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    if path is None:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    """WHAT:       command-line options.
    WHY:          the CLI contract in the module docstring.
    RUNS WHEN:    main().
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      parsed namespace.
    TEST:         tests/test_comments.py::test_cli_reads_findings_or_a_compare, ::test_cli_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen labelled review comments")
    ap.add_argument("--findings", help="findings.json ({\"findings\": [...]})")
    ap.add_argument("--compare", help="output of tk_rereview.py compare (findings + fixed)")
    ap.add_argument("--spec", help="output of tk_spec_check.py pr (praise for criteria with code + test)")
    ap.add_argument("--deterministic", choices=["passed", "failed"], help="result of the deterministic layer")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       reads the inputs, prints {comments, praise} as JSON, returns the exit code.
    WHY:          one entry point for tk-review-pr.
    RUNS WHEN:    `python tk_comments.py ...`.
    PARAMS:       argv: arguments (None = sys.argv).
    RETURNS:      0 printed · 2 no input or bad input (message on stderr, nothing on stdout).
    RAISES:       ValueError inside when no findings list is given; it is caught here like every input error
                  and becomes exit 2, so nothing reaches the caller.
    TEST:         tests/test_comments.py::test_cli_reads_findings_or_a_compare, ::test_cli_refuses_bad_input
    CHANGED:      2026-12-07 · LilCheesy · review comment labels · new"""
    a = parse_args(argv)
    try:
        src = _load(a.compare) or _load(a.findings)
        if src is None or not isinstance(src.get("findings"), list):
            raise ValueError("give --findings or --compare with a \"findings\" list")
        out = {"comments": comments(src["findings"]),
               "praise": praise(src.get("fixed"), _load(a.spec), a.deterministic)}
    except (OSError, ValueError, KeyError, TypeError) as e:  # nothing half-printed: the caller sees exit 2
        print(f"tk_comments: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_INPUT
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
