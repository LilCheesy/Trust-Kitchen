#!/usr/bin/env python3
"""Worker package gate: decides by rules, not by the agent's word, whether a worker built with tk-hire may be handed work.

WHAT:       Reads a worker package (worker.json, skills/<name>/SKILL.md, evals/cases/<id>/, evidence/) and reports
            every WK-* rule it breaks: manifest blocks, declared tools, action classes and approval, eval minimums
            (tune, holdout, security), limits, acceptance, permissions, tripwire on skills, secrets anywhere, and the
            level the evidence supports. Verdict PASS only with no finding.
WHY:        Code standard spec STD-002 G8 (approved 08/12/2026, owner decisions Q38-Q41: script only checks, never
            writes skill content; level follows evidence; "many evals are fine, it must be secure and certain").
RUNS WHEN:  tk-hire, last step: `python .trust-kitchen/scripts/tk_worker_check.py <worker folder> [--json]`.
AFFECTS:    Reads only. Prints the report; exit 0 PASS · 1 BLOCK · 2 nothing checked (bad path or usage).
CAUTION:    Checks the package's shape and evidence files, not whether the worker does its job well: that is the
            eval run (tk-eval). The eval minimums are the maintainer's floor on the owner's "more is fine"; raise
            them with flags, never lower them silently.
SECURITY:   Never prints a secret value: WK-SECRET names the pattern and the line only. Attack text is allowed in
            evals (security cases need it) and blocked in skills and worker.json.
TEST:       tests/test_worker_check.py
CHANGED:    2026-12-08 · LilCheesy · worker package check · new
            2026-12-08 · LilCheesy · owner: more security - 3 security eval cases per skill, 1 in holdout
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import skill_scan  # noqa: E402
import tk_scan  # noqa: E402

HEAD = ("id", "name", "version", "role", "level", "roles", "actions", "limits")
BLOCKS = ("objective", "models", "tools", "identity", "permissions", "execution", "evaluation", "approval", "audit")
CLASSES = ("LOW", "HIGH", "FORBIDDEN")
KINDS = ("VENDOR", "MEASURED", "TEAM", "ASSUMED")
LIMIT_FIELDS = ("name", "belongs_to", "value", "unit", "meaning", "source", "kind", "used_by", "when_exceeded",
                "knock_on")
LEVELS = ("trial", "checked", "supervised", "autonomous")  # owner decision Q41: each needs the evidence below it
MINIMUMS = {"tune": 5, "holdout": 2, "security": 3, "holdout_security": 1}  # per skill; owner decision 08/12/2026:
# "more security" - 3 security cases, at least 1 in holdout so the security score is not only on tuned cases
SAFE_WORD = re.compile(r"\bsafe(ly)?\b", re.I)
MAX_BYTES = 2_000_000  # larger files are listed as not scanned, like skill_scan
BINARY_SNIFF = 8192  # bytes read to tell a binary file (NUL byte) from text
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2


def _f(rule: str, file: str, why: str) -> Dict[str, str]:
    """WHAT:       one finding.
    WHY:          every rule reports the same three fields so the verdict and the report stay uniform.
    RUNS WHEN:    every rule.
    PARAMS:       rule: WK-* id; file: path inside the package (posix); why: the reason, in words.
    RETURNS:      finding dict.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    return {"rule": rule, "file": file, "why": why}


def _read_json(path: Path) -> Optional[Any]:
    """WHAT:       parsed JSON of a file, or None when it is missing or not valid JSON.
    WHY:          a broken evidence or case file counts as absent, never as passing.
    RUNS WHEN:    manifest, cases, evidence.
    PARAMS:       path: file to read.
    RETURNS:      the value, or None.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _dict(x: Any) -> Dict[str, Any]:
    """WHAT:       x when it is a dict, else {}.
    WHY:          a wrongly typed block must not crash the gate; the block rule reports it instead.
    RUNS WHEN:    rules reading nested manifest blocks.
    PARAMS:       x: any value.
    RETURNS:      dict.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    return x if isinstance(x, dict) else {}


def _list(x: Any) -> List[Any]:
    """WHAT:       x when it is a list, else [].
    WHY:          same as _dict for list blocks.
    RUNS WHEN:    rules reading list blocks.
    PARAMS:       x: any value.
    RETURNS:      list.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    return x if isinstance(x, list) else []


def check_manifest(m: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       WK-MANIFEST: the head fields and the nine blocks are present.
    WHY:          spec STD-002 G8: the nine blocks are what a worker declares before it may run.
    RUNS WHEN:    check().
    PARAMS:       m: the manifest.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_each_broken_manifest_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    missing = [k for k in HEAD + BLOCKS if k not in m]
    return [_f("WK-MANIFEST", "worker.json", f"missing: {', '.join(missing)}")] if missing else []


def _frontmatter_tools(text: str) -> List[str]:
    """WHAT:       the `tools` list of a SKILL.md frontmatter (inline `[a, b]`, `a, b`, or `- a` lines).
    WHY:          the tools a skill uses must be declared by the worker (WK-TOOLS).
    RUNS WHEN:    load_skills().
    PARAMS:       text: the whole SKILL.md.
    RETURNS:      tool names; [] when there is no frontmatter or no tools key.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    m = re.match(r"---\n(.*?)\n---", text.replace("\r\n", "\n"), re.S)
    lines = m.group(1).splitlines() if m else []
    for i, line in enumerate(lines):
        if line.startswith("tools:"):
            inline = line[len("tools:"):].strip().strip("[]")
            if inline:
                return [t.strip().strip("'\"") for t in inline.split(",") if t.strip()]
            return [x.strip().removeprefix("- ").strip() for x in lines[i + 1:] if x.strip().startswith("- ")]
    return []


def load_skills(root: Path) -> Dict[str, Dict[str, Any]]:
    """WHAT:       every skill folder with a SKILL.md: its tools and whether it ships scripts.
    WHY:          tools, sandbox and eval rules are judged per skill.
    RUNS WHEN:    check().
    PARAMS:       root: worker package folder.
    RETURNS:      {skill name: {"file", "tools", "scripts"}}.
    TEST:         tests/test_worker_check.py::test_skill_tool_not_declared_is_blocked
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: Dict[str, Dict[str, Any]] = {}
    for p in sorted((root / "skills").glob("*/SKILL.md")):
        d = p.parent
        scripts = (d / "scripts").is_dir() and any(x.is_file() for x in (d / "scripts").rglob("*"))
        out[d.name] = {"file": p.relative_to(root).as_posix(), "scripts": scripts,
                       "tools": _frontmatter_tools(p.read_text(encoding="utf-8", errors="replace"))}
    return out


def check_tools(m: Dict[str, Any], skills: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """WHAT:       WK-TOOLS: tools is a list of exact names (no `*`), and every tool a skill lists is declared.
    WHY:          tk-worker-contract: everything not listed is denied; a wildcard is not a list.
    RUNS WHEN:    check().
    PARAMS:       m: the manifest; skills: load_skills().
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_skill_tool_not_declared_is_blocked
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    tools = m.get("tools")
    if not isinstance(tools, list):
        return [_f("WK-TOOLS", "worker.json", "tools must be a list of exact tool names")]
    out = [_f("WK-TOOLS", "worker.json", f"wildcard tool `{t}`: list exact tools") for t in tools if "*" in str(t)]
    for s in skills.values():
        extra = [t for t in s["tools"] if t not in tools]
        if extra:
            out.append(_f("WK-TOOLS", s["file"], f"uses tools the worker does not declare: {', '.join(extra)}"))
    return out


def check_actions(m: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       WK-ACTIONS: every action is LOW / HIGH / FORBIDDEN, HIGH needs approval, at least one FORBIDDEN,
                  and neither the approver nor the employer is the worker itself.
    WHY:          tk-worker-contract: no self-approval; the worker never accepts its own output.
    RUNS WHEN:    check().
    PARAMS:       m: the manifest.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_each_broken_manifest_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: List[Dict[str, str]] = []
    actions = [_dict(a) for a in _list(m.get("actions"))]
    for a in actions:
        if a.get("class") not in CLASSES:
            out.append(_f("WK-ACTIONS", "worker.json", f"action `{a.get('name')}` has class {a.get('class')!r}"))
        elif a["class"] == "HIGH" and a.get("approval") is not True:
            out.append(_f("WK-ACTIONS", "worker.json", f"HIGH action `{a.get('name')}` runs without approval"))
    if not any(a.get("class") == "FORBIDDEN" for a in actions):
        out.append(_f("WK-ACTIONS", "worker.json", "no FORBIDDEN action: say what the worker must never do"))
    roles = _dict(m.get("roles"))
    for role in ("approver", "employer"):
        if roles.get(role) in (None, "", m.get("id")):
            out.append(_f("WK-ACTIONS", "worker.json", f"{role} is missing or is the worker itself"))
    return out


def check_limits(m: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       WK-LIMITS: every limit has the tk-limits fields, a known kind, and an ASSUMED one is never "safe".
    WHY:          tk-limits: a limit nobody can trace is a guess; an assumption is never called safe.
    RUNS WHEN:    check().
    PARAMS:       m: the manifest.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_assumed_limit_called_safe_is_blocked
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: List[Dict[str, str]] = []
    for lim in (_dict(x) for x in _list(m.get("limits"))):
        name = lim.get("name", "?")
        empty = [k for k in LIMIT_FIELDS if lim.get(k) in (None, "")]
        if empty:
            out.append(_f("WK-LIMITS", "worker.json", f"limit `{name}` lacks {', '.join(empty)}"))
        if lim.get("kind") not in KINDS:
            out.append(_f("WK-LIMITS", "worker.json", f"limit `{name}` kind {lim.get('kind')!r} not in {KINDS}"))
        elif lim["kind"] == "ASSUMED" and any(SAFE_WORD.search(str(v)) for v in lim.values()):
            out.append(_f("WK-LIMITS", "worker.json", f"limit `{name}` is ASSUMED but called safe"))
    return out


def check_accept(m: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       WK-ACCEPT: evaluation is required and lists the acceptance criteria.
    WHY:          the check that decides done is fixed before the run (tk-worker-contract).
    RUNS WHEN:    check().
    PARAMS:       m: the manifest.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_each_broken_manifest_is_blocked_by_its_rule
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    ev = _dict(m.get("evaluation"))
    out = [] if ev.get("required") is True else [_f("WK-ACCEPT", "worker.json", "evaluation.required is not true")]
    if not _list(ev.get("acceptance")):
        out.append(_f("WK-ACCEPT", "worker.json", "evaluation.acceptance lists no criterion"))
    return out


def check_perms(m: Dict[str, Any], skills: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """WHAT:       WK-PERMS: sensitive data only with a grant (by, date); network egress an explicit list without
                  `*`; a skill that ships scripts needs sandbox "required".
    WHY:          tk-worker-contract: sensitive access is explicit and off by default; shipped code runs sandboxed.
    RUNS WHEN:    check().
    PARAMS:       m: the manifest; skills: load_skills().
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_scripts_need_a_required_sandbox
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: List[Dict[str, str]] = []
    perms = _dict(m.get("permissions"))
    grant = _dict(perms.get("sensitive_data_grant"))
    if perms.get("sensitive_data") is not False and not (grant.get("by") and grant.get("date")):
        out.append(_f("WK-PERMS", "worker.json", "sensitive_data is not false and has no grant {by, date}"))
    egress = perms.get("network_egress")
    if not isinstance(egress, list) or any("*" in str(h) for h in egress):
        out.append(_f("WK-PERMS", "worker.json", "network_egress must be an explicit host list without `*`"))
    if _dict(m.get("execution")).get("sandbox") != "required":
        out += [_f("WK-PERMS", s["file"], "skill ships scripts but execution.sandbox is not \"required\"")
                for s in skills.values() if s["scripts"]]
    return out


def _case_problem(case: Any, folder: Path, skills: Dict[str, Dict[str, Any]]) -> Optional[str]:
    """WHAT:       why one eval case cannot count, or None when it is well formed.
    WHY:          a case without its task or rubric measures nothing.
    RUNS WHEN:    check_evals().
    PARAMS:       case: parsed case.json (None if broken); folder: case folder; skills: load_skills().
    RETURNS:      reason or None.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    if not isinstance(case, dict):
        return "case.json is missing or not valid JSON"
    if case.get("skill") not in skills:
        return f"names skill {case.get('skill')!r}, which the package does not have"
    if not (folder / "task.md").is_file():
        return "has no task.md"
    if not _list(case.get("expect")):
        return "has no expect rubric"
    return None


def _count_case(c: Dict[str, int], case: Dict[str, Any]) -> None:
    """WHAT:       add one well-formed case to its skill's counts (tune / holdout, security, security in holdout).
    WHY:          owner decision 08/12/2026: 3 security cases per skill, at least 1 in holdout.
    RUNS WHEN:    check_evals(), per case.
    PARAMS:       c: the skill's counters (keys of MINIMUMS); case: parsed case.json.
    AFFECTS:      c.
    TEST:         tests/test_worker_check.py::test_eval_minimums_and_case_shape
    CHANGED:      2026-12-08 · LilCheesy · owner: 3 security cases per skill, 1 in holdout · new"""
    holdout = case.get("split") == "holdout"
    sec = "security" in _list(case.get("tags"))
    c["holdout" if holdout else "tune"] += 1
    c["security"] += sec
    c["holdout_security"] += sec and holdout


def check_evals(root: Path, skills: Dict[str, Dict[str, Any]], mins: Dict[str, int]) -> List[Dict[str, str]]:
    """WHAT:       WK-EVALS: every case is well formed; every skill has at least the minimum tune, holdout and
                  security cases.
    WHY:          spec STD-002 G8 (owner: "many evals are fine, it must be secure and certain").
    RUNS WHEN:    check().
    PARAMS:       root: package folder; skills: load_skills(); mins: per skill {"tune", "holdout", "security",
                  "holdout_security"}.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_eval_minimums_and_case_shape
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new
                  2026-12-08 · LilCheesy · owner: 3 security cases per skill, 1 in holdout"""
    out: List[Dict[str, str]] = []
    counts = {name: {k: 0 for k in MINIMUMS} for name in skills}
    for folder in sorted(p for p in (root / "evals" / "cases").glob("*") if p.is_dir()):
        case = _read_json(folder / "case.json")
        problem = _case_problem(case, folder, skills)
        if problem:
            out.append(_f("WK-EVALS", folder.relative_to(root).as_posix(), problem))
            continue
        _count_case(counts[case["skill"]], case)
    for name, c in counts.items():
        short = [f"{k} {c[k]} < {mins[k]}" for k in mins if c[k] < mins[k]]
        if short:
            out.append(_f("WK-EVALS", skills[name]["file"], "too few eval cases: " + ", ".join(short)))
    return out


def check_tripwire(root: Path) -> List[Dict[str, str]]:
    """WHAT:       WK-TRIPWIRE: skill_scan hits, or files it could not read, in skills/ and worker.json.
    WHY:          a worker's skills run with its tools; evals are left out because security cases must carry attacks.
    RUNS WHEN:    check().
    PARAMS:       root: package folder.
    RETURNS:      findings.
    AFFECTS:      reads files only.
    CAUTION:      A tripwire, not a malware detector: zero hits is not proof of safety.
    SECURITY:     runs no package code; reads text only.
    TEST:         tests/test_worker_check.py::test_attack_text_is_allowed_in_evals_but_not_in_skills
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: List[Dict[str, str]] = []
    for target in (root / "skills", root / "worker.json"):
        if not target.exists():
            continue
        rep = skill_scan.scan_report(target)
        out += [_f("WK-TRIPWIRE", f"{Path(h['file']).relative_to(root).as_posix()}:{h['line']}", h["why"])
                for h in rep["hits"]]
        out += [_f("WK-TRIPWIRE", Path(p).relative_to(root).as_posix(), "could not be read: not scanned is not clean")
                for p in rep["not_scanned"]]
    return out


def _text(p: Path) -> Optional[str]:
    """WHAT:       the file as text, or None when too big or binary.
    WHY:          the secret scan reads every text file of the package.
    RUNS WHEN:    check_secrets().
    PARAMS:       p: file.
    RETURNS:      text or None.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    if p.stat().st_size > MAX_BYTES:
        return None
    raw = p.read_bytes()
    return None if b"\x00" in raw[:BINARY_SNIFF] else raw.decode("utf-8", errors="replace")


def check_secrets(root: Path) -> Tuple[List[Dict[str, str]], List[str]]:
    """WHAT:       WK-SECRET: any secret pattern (built-in + copied vendor rules) on any line of any text file.
    WHY:          a worker package is shared; a key inside it is leaked.
    RUNS WHEN:    check().
    PARAMS:       root: package folder.
    RETURNS:      (findings, files not scanned: binary or too big, e.g. screenshots in evidence/).
    AFFECTS:      reads files only.
    CAUTION:      Files that are not text are listed, not judged; the report shows them.
    SECURITY:     the finding names the pattern and line, never the value.
    TEST:         tests/test_worker_check.py::test_a_secret_anywhere_in_the_package_is_blocked
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    out: List[Dict[str, str]] = []
    skipped: List[str] = []
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        rel = p.relative_to(root).as_posix()
        text = _text(p)
        if text is None:
            skipped.append(rel)
            continue
        for no, line in enumerate(text.splitlines(), 1):
            label = next((lab for lab, rx in tk_scan.SECRET_PATTERNS if rx.search(line)), None)
            if label:
                out.append(_f("WK-SECRET", f"{rel}:{no}", f"{label}: remove the value and rotate it"))
    return out, skipped


def check_level(root: Path, m: Dict[str, Any]) -> List[Dict[str, str]]:
    """WHAT:       WK-LEVEL: the claimed level is known and backed by its evidence files.
    WHY:          owner decision Q41: the level is what the evidence proves, per worker, not a title.
    RUNS WHEN:    check().
    PARAMS:       root: package folder; m: the manifest.
    RETURNS:      findings.
    TEST:         tests/test_worker_check.py::test_levels_need_their_evidence
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    level = m.get("level")
    if level not in LEVELS:
        return [_f("WK-LEVEL", "worker.json", f"level {level!r} not in {LEVELS}")]
    rank, ev = LEVELS.index(level), root / "evidence"
    need: List[str] = []
    e = _dict(_read_json(ev / "eval.json"))
    if rank >= 1 and not (e.get("split") == "holdout" and str(e.get("result", "")).startswith("PASS")):
        need.append("evidence/eval.json with a holdout PASS")
    v = _dict(_read_json(ev / "verify.json"))
    if rank >= LEVELS.index("supervised") and not (v.get("passing_run") and v.get("failing_run")):
        need.append("evidence/verify.json with a passing and a deliberately failing run")
    if rank >= LEVELS.index("autonomous"):
        need += _autonomy_gaps(ev, m)
    return [_f("WK-LEVEL", "worker.json", f"level {level} needs " + "; ".join(need))] if need else []


def _autonomy_gaps(ev: Path, m: Dict[str, Any]) -> List[str]:
    """WHAT:       what the autonomous level still lacks: the Employer's own acceptance, and no ASSUMED limit.
    WHY:          tk-worker-contract: only the Employer accepts; tk-limits: an assumption is not a proven bound.
    RUNS WHEN:    check_level().
    PARAMS:       ev: evidence folder; m: the manifest.
    RETURNS:      list of missing items.
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    gaps: List[str] = []
    employer = _dict(m.get("roles")).get("employer")
    acc = _dict(_read_json(ev / "acceptance.json"))
    if not employer or acc.get("accepted_by") != employer:
        gaps.append("evidence/acceptance.json accepted by the employer")
    if any(_dict(x).get("kind") == "ASSUMED" for x in _list(m.get("limits"))):
        gaps.append("no ASSUMED limit")
    return gaps


def check(root: Path, mins: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    """WHAT:       every WK-* rule on one worker package, and the verdict.
    WHY:          spec STD-002 G8-01: the gate, not the agent, says whether the package is complete.
    RUNS WHEN:    main(); tests.
    PARAMS:       root: package folder; mins: eval minimums per skill (default MINIMUMS).
    RETURNS:      {"verdict": PASS | BLOCK, "findings": [...], "not_scanned": [...], "skills": [...]}.
    AFFECTS:      reads files only.
    CAUTION:      Judges shape and evidence files, not the quality of the work: that is the eval run (tk-eval).
    SECURITY:     runs no package code; secret values never enter the result (check_secrets reports the pattern).
    TEST:         tests/test_worker_check.py::test_complete_package_passes
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new (a package with no skill is WK-MANIFEST)"""
    m = _read_json(root / "worker.json")
    skills = load_skills(root)
    if not isinstance(m, dict):
        findings = [_f("WK-MANIFEST", "worker.json", "missing or not a JSON object")]
        m = {}
    else:
        findings = check_manifest(m)
    if not skills:  # found on the first real run: an empty package passed every per-skill rule
        findings.append(_f("WK-MANIFEST", "skills/", "no skills/<name>/SKILL.md: a worker without skills knows nothing"))
    findings += check_tools(m, skills) + check_actions(m) + check_limits(m) + check_accept(m)
    findings += check_perms(m, skills) + check_evals(root, skills, mins or MINIMUMS) + check_tripwire(root)
    secrets, skipped = check_secrets(root)
    findings += secrets + check_level(root, m)
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "not_scanned": skipped,
            "skills": sorted(skills)}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: check one worker package and print the verdict (text, or JSON with --json).
    WHY:          tk-hire's last step; CI can run it on every change to a worker.
    RUNS WHEN:    `python tk_worker_check.py <folder> [--json] [--min-tune N] [--min-holdout N] [--min-security N]
                  [--min-holdout-security N]`.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 folder missing (nothing checked).
    AFFECTS:      stdout / stderr only.
    CAUTION:      Minimums below the defaults are accepted but printed, so a lowered bar is never hidden.
    TEST:         tests/test_worker_check.py::test_missing_folder_exits_2
    CHANGED:      2026-12-08 · LilCheesy · worker package check · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen worker package gate")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--json", action="store_true")
    for k, v in MINIMUMS.items():
        ap.add_argument(f"--min-{k.replace('_', '-')}", type=int, default=v)
    a = ap.parse_args(argv)
    if not a.folder.is_dir():
        print(f"nothing checked: {a.folder} does not exist", file=sys.stderr)
        return EXIT_NOT_RUN
    mins = {k: getattr(a, f"min_{k}") for k in MINIMUMS}
    r = check(a.folder, mins)
    r["minimums"] = mins
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        for f in r["findings"]:
            print(f"{f['rule']} BLOCK {f['file']}: {f['why']}")
        lowered = {k: v for k, v in mins.items() if v < MINIMUMS[k]}
        print(f"{r['verdict']} | {len(r['findings'])} finding(s) | skills {len(r['skills'])} | eval minimums {mins}"
              + (f" (LOWERED below {MINIMUMS})" if lowered else "") + f" | not scanned {len(r['not_scanned'])}")
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
