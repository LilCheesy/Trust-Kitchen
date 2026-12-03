"""Phase 3c commit and PR rules: M5 one concern per commit, M6 formatting not mixed with logic, M7 commit language,
M8 no commit on a protected branch, M9 branch name, P2 picture for UI changes, P3 large PR states why, P4 schema change
has a migration note, P8 security and personal-data sections, P9 evidence level on "done" claims.

WHAT:       Change rules over ctx.commits, ctx.branch, ctx.diff_files and the PR description (ctx.pr_body).
WHY:        Code standard spec M5–M9, P2–P4, P8, P9 + A12 step 5 (phase 3c). P6, P7, P10 need the live PR state
            (reviewers, mergeability, owner approvals) and live in action_guard.py instead (spec A8).
RUNS WHEN:  engine.review(), once per change; P rules only when a PR is reviewed (ctx.pr_mode).
AFFECTS:    Reads changed files' diffs only. Writes nothing.
CAUTION:    M5 areas are top-level folders unless config commit_areas maps globs to names (ASSUMED grouping). M6 sees
            formatting by whitespace-insensitive equality of removed / added lines. M7 detects Vietnamese only by its
            letters. P2 / P3 / P9 are warnings by spec.
CHANGED:    2026-12-03 · LilCheesy · code standard phase 3c · new
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import PurePosixPath
from typing import Dict, List, Set

from .core import BLOCK, WARN, Context, Evidence, Finding
from .diff_model import FileDiff
from .rules_data import _files
from .rules_text import ChangeRule

VI_LETTERS = re.compile(r"[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]", re.I)
PR_LOC = "PR description"


def _area(path: str, ctx: Context) -> str:
    """WHAT:       the area of a path: the first config commit_areas glob that matches, else the top-level folder.
    WHY:          spec M5 "vùng" — configurable, with a plain default.
    RUNS WHEN:    CommitScope.detect_change().
    PARAMS:       path: repo-relative path; ctx: run context.
    RETURNS:      area name ("" for files at the root).
    TEST:         tests/test_review_rules_phase3c.py::test_m5_commit_touching_many_areas_warns
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    for name, globs in (ctx.config.get("commit_areas") or {}).items():
        if any(fnmatch.fnmatch(path, g) for g in globs):
            return name
    parts = PurePosixPath(path).parts
    return parts[0] if len(parts) > 1 else ""


class CommitScope(ChangeRule):
    """WHAT:       M5 (see module docstring).
    WHY:          spec M5: a commit that touches many unrelated areas cannot be reverted or reviewed as one decision.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "M5"
    severity = WARN
    algorithm = "distinct areas per commit (config commit_areas, else top-level folder) minus ignored areas ≥ limit"
    title = "one concern per commit"

    def detect_change(self, ctx: Context) -> List[Finding]:
        ignore = set(ctx.config["commit_areas_ignore"])
        out = []
        for c in (c for c in ctx.commits if c.parents <= 1):
            areas = sorted({_area(p, ctx) for p in c.files} - ignore - {""})
            if len(areas) >= ctx.config["m5_max_areas"]:
                out.append(self.at_commit(c, f"areas: {', '.join(areas)}", f"One commit touches {len(areas)} areas "
                                          f"({', '.join(areas)}): it cannot be reviewed or reverted as one change.",
                                          "Split it into one commit per area (git add -p, then commit each part)."))
        return out


def _formatting_only(d: FileDiff) -> bool:
    """WHAT:       True when a modified file's removed and added lines are equal once all whitespace is removed.
    WHY:          spec M6 — a whitespace / reflow-only change is formatting.
    RUNS WHEN:    MixedFormatting.detect_change().
    PARAMS:       d: file diff.
    RETURNS:      bool (False for files with no added lines).
    TEST:         tests/test_review_rules_phase3c.py::test_m6_mass_formatting_mixed_with_logic_warns
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    squash = lambda lines: re.sub(r"\s+", "", "".join(lines))  # noqa: E731 — one-line normaliser
    return d.status == "modified" and bool(d.added) and squash(d.removed) == squash(d.added.values())


class MixedFormatting(ChangeRule):
    """WHAT:       M6 (see module docstring).
    WHY:          spec M6: logic hidden inside a mass reformat is not reviewed.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "M6"
    severity = WARN
    algorithm = "whitespace-insensitive equality per file: ≥ N formatting-only files plus ≥ 1 logic file"
    title = "formatting not mixed with logic"

    def detect_change(self, ctx: Context) -> List[Finding]:
        changed = [d for d in ctx.diff_files if d.status != "deleted" and (d.added or d.removed)]
        fmt = [d.path for d in changed if _formatting_only(d)]
        logic = [d.path for d in changed if d.path not in fmt]
        if len(fmt) < ctx.config["m6_min_format_files"] or not logic:
            return []
        ev = [Evidence(1, fmt[0], 0, f"formatting only: {', '.join(fmt[:5])}", "SOURCE"),
              Evidence(2, logic[0], 0, f"logic: {', '.join(logic[:5])}", "SINK")]
        return [self.make(fmt[0], 0, ev, f"{len(fmt)} files are only reformatted in the same change as logic edits: "
                          "the logic change hides among them.", "Commit the reformat alone first, then the logic.")]


class CommitLanguage(ChangeRule):
    """WHAT:       M7 (see module docstring).
    WHY:          spec M7: one language in the history keeps `git log` searchable for everyone on the repo.
    RUNS WHEN:    engine.review(), once (only when config commit_language is set).
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "M7"
    severity = WARN
    algorithm = "Vietnamese-letter detection on the subject against config commit_language (en / vi)"
    title = "commit language matches the repo"

    def detect_change(self, ctx: Context) -> List[Finding]:
        want = ctx.config.get("commit_language")
        if want not in ("en", "vi"):
            return []
        wrong = [c for c in ctx.commits if bool(VI_LETTERS.search(c.subject)) != (want == "vi")
                 and len(c.subject.split()) >= ctx.config["m7_min_words"]]
        return [self.at_commit(c, c.subject, f"Subject is not in the repo's commit language ({want}).",
                               f"Write the subject in {'English' if want == 'en' else 'Vietnamese'}.") for c in wrong]


class ProtectedBranch(ChangeRule):
    """WHAT:       M8 (see module docstring).
    WHY:          spec M8: a commit on main / develop skips review entirely.
    RUNS WHEN:    engine.review(), once (needs ctx.branch).
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "M8"
    severity = BLOCK
    algorithm = "current branch ∈ config protected_branches while commits are being judged outside a PR"
    title = "no commits straight onto a protected branch"

    def detect_change(self, ctx: Context) -> List[Finding]:
        if ctx.pr_mode or not ctx.commits or ctx.branch not in ctx.config["protected_branches"]:
            return []
        return [self.at_commit(ctx.commits[0], f"branch {ctx.branch}", f"Commits are made directly on protected "
                               f"branch `{ctx.branch}`: nothing reviews them before everyone builds on them.",
                               "Move the commits to a work branch (git switch -c <name>) and open a PR.")]


class BranchName(ChangeRule):
    """WHAT:       M9 (see module docstring).
    WHY:          spec M9: a predictable branch name tells who works on what.
    RUNS WHEN:    engine.review(), once (only when config branch_pattern is set).
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "M9"
    severity = WARN
    algorithm = "full regex match of the branch name against config branch_pattern"
    title = "branch name follows the pattern"

    def detect_change(self, ctx: Context) -> List[Finding]:
        pattern, name = ctx.config.get("branch_pattern"), ctx.branch
        if not pattern or not name or name in ctx.config["protected_branches"] or re.fullmatch(pattern, name):
            return []
        loc = f"branch {name}"
        return [self.make(loc, 0, [Evidence(1, loc, 0, name, "DECL")], f"Branch `{name}` does not follow the pattern "
                          f"`{pattern}`.", "Rename it: git branch -m <person>-<work>.")]


class _PrRule(ChangeRule):
    """WHAT:       base of the PR-description rules: quiet unless a PR is reviewed; a finding located at the PR text.
    WHY:          one place for the PR location and the pr_mode switch.
    RUNS WHEN:    subclasses.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    group = "P"

    def at_pr(self, text: str, why: str, fix: str) -> Finding:
        """WHAT:       a finding located at the PR description, quoting `text`.
        WHY:          the PR text has no file:line; its location is the description itself.
        RUNS WHEN:    detect_change() of the PR rules.
        PARAMS:       text: quoted evidence; why: harm; fix: remedy.
        RETURNS:      the finding.
        TEST:         tests/test_review_rules_phase3c.py::test_p8_pr_must_state_security_and_personal_data
        CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
        return self.make(PR_LOC, 0, [Evidence(1, PR_LOC, 0, text[:200], "MISSING")], why, fix)


class UiPicture(_PrRule):
    """WHAT:       P2 (see module docstring).
    WHY:          spec P2: a reviewer cannot judge a UI change from code alone.
    RUNS WHEN:    engine.review(), once, in PR mode.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "P2"
    severity = WARN
    algorithm = "front-end files in the diff (frontend_suffixes) and no image / video reference in the PR text"
    title = "UI changes show a picture"

    def detect_change(self, ctx: Context) -> List[Finding]:
        ui = [d.path for d in ctx.diff_files if d.status != "deleted"
              and PurePosixPath(d.path).suffix.lower() in ctx.config["frontend_suffixes"]]
        if not ctx.pr_mode or not ui or re.search(ctx.config["pr_media_pattern"], ctx.pr_body or ""):
            return []
        return [self.at_pr(f"UI files: {', '.join(ui[:5])}", "The PR changes the UI but shows no screenshot or video: "
                           "the reviewer cannot see what users will see.", "Add a screenshot or a short video.")]


class LargePr(_PrRule):
    """WHAT:       P3 (see module docstring).
    WHY:          spec P3: review quality drops sharply on very large changes.
    RUNS WHEN:    engine.review(), once, in PR mode.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "P3"
    severity = WARN
    algorithm = "Σ added + removed lines over the diff > pr_max_lines and no stated reason (pr_large_reason_pattern)"
    title = "large PRs say why"

    def detect_change(self, ctx: Context) -> List[Finding]:
        size = sum(len(d.added) + len(d.removed) for d in ctx.diff_files)
        if not ctx.pr_mode or size <= ctx.config["pr_max_lines"] or \
                re.search(ctx.config["pr_large_reason_pattern"], ctx.pr_body or ""):
            return []
        return [self.at_pr(f"{size} changed lines", f"The PR changes {size} lines (limit {ctx.config['pr_max_lines']}) "
                           "and does not say why it cannot be split.", "Split it, or add 'Why large: …' to the text.")]


class SchemaMigrationNote(_PrRule):
    """WHAT:       P4 (see module docstring).
    WHY:          spec P4: a schema change without an upgrade path breaks existing databases on deploy.
    RUNS WHEN:    engine.review(), once, in PR mode.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "P4"
    severity = BLOCK
    algorithm = "schema-source files in the diff → PR text must match migration_note_pattern and pr_old_data_pattern"
    title = "schema changes describe the migration"

    def detect_change(self, ctx: Context) -> List[Finding]:
        schema = _schema_paths(ctx)
        touched = [d.path for d in ctx.diff_files if d.path in schema]
        body = ctx.pr_body or ""
        noted = re.search(ctx.config["migration_note_pattern"], body) and \
            re.search(ctx.config["pr_old_data_pattern"], body)
        if not ctx.pr_mode or not touched or noted:
            return []
        return [self.at_pr(f"schema files: {', '.join(touched[:5])}", "The PR changes the database schema but does not "
                           "say how existing databases are upgraded and what happens to old data.",
                           "Add 'Migration: …' with the upgrade step and how existing rows are handled.")]


def _schema_paths(ctx: Context) -> Set[str]:
    """WHAT:       repo paths of every configured schema source (any kind).
    WHY:          P4 shares the schema_sources config of D1–D3.
    RUNS WHEN:    SchemaMigrationNote.detect_change().
    PARAMS:       ctx: run context.
    RETURNS:      set of paths.
    TEST:         tests/test_review_rules_phase3c.py::test_p4_schema_change_needs_migration_and_old_data_note
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    return {p for globs in (ctx.config.get("schema_sources") or {}).values() for p in _files(ctx, globs)}


class SecuritySections(_PrRule):
    """WHAT:       P8 (see module docstring).
    WHY:          spec P8: the author must say whether permissions, tenants, secrets, external URLs or personal data are
                  touched — the reviewer cannot infer it reliably.
    RUNS WHEN:    engine.review(), once, in PR mode.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "P8"
    severity = BLOCK
    algorithm = "heading / label extraction against pr_required_sections synonym sets"
    title = "PR states security and personal-data impact"

    def detect_change(self, ctx: Context) -> List[Finding]:
        if not ctx.pr_mode:
            return []
        heads = [ln.strip().lower() for ln in (ctx.pr_body or "").splitlines()
                 if re.match(r"^\s*(#+\s|\*\*[^*]+\*\*|[^:]{1,40}:)", ln)]
        missing = _missing_sections(heads, ctx.config["pr_required_sections"])
        if not missing:
            return []
        return [self.at_pr(f"headings: {heads or 'none'}", f"The PR does not state: {', '.join(missing)}.",
                           "Add '## Security' (auth / tenant / secrets / external URLs touched?) and "
                           "'## Personal data' (yes / no, what).")]


def _missing_sections(heads: List[str], required: Dict[str, List[str]]) -> List[str]:
    """WHAT:       names of required sections none of whose synonyms appears in a heading.
    WHY:          spec P8 synonyms (English / Vietnamese) live in config.
    RUNS WHEN:    SecuritySections.detect_change().
    PARAMS:       heads: lower-cased heading lines; required: {name: [synonyms]}.
    RETURNS:      missing names.
    TEST:         tests/test_review_rules_phase3c.py::test_p8_pr_must_state_security_and_personal_data
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    return [k for k, words in required.items() if not any(w in h for h in heads for w in words)]


class EvidenceLevel(_PrRule):
    """WHAT:       P9 (see module docstring).
    WHY:          spec P9 (the owner's evidence scale 0–5): "done" without a level cannot be checked.
    RUNS WHEN:    engine.review(), once, in PR mode.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3c · new"""
    id = "P9"
    severity = WARN
    algorithm = "lines matching done_claim_pattern without evidence_level_pattern on the same line"
    title = "done claims carry an evidence level"

    def detect_change(self, ctx: Context) -> List[Finding]:
        if not ctx.pr_mode:
            return []
        done, level = ctx.config["done_claim_pattern"], ctx.config["evidence_level_pattern"]
        bare = [ln.strip() for ln in (ctx.pr_body or "").splitlines() if re.search(done, ln) and not re.search(level, ln)]
        return [self.at_pr(ln, "A 'done' claim has no evidence level: nobody can tell whether it was proven on a "
                           "clean machine or only said.", "Add the level, e.g. '(level 3: clean clone, cmd …)'.")
                for ln in bare]


CHANGE_RULES = [CommitScope, MixedFormatting, CommitLanguage, ProtectedBranch, BranchName, UiPicture, LargePr,
                SchemaMigrationNote, SecuritySections, EvidenceLevel]
