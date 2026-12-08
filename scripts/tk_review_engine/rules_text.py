"""Change-level rules: commit messages, commit authors, the pull request description, and config-file rules
(compose secrets, Docker images).

WHAT:       Commit rules M1-M4 and PR rule P1 judge the change as a whole (not a file). Config rules S9 and O1
            judge YAML / Dockerfile lines the change added.
WHY:        Code standard spec M1-M4, P1, S9, O1 — history and release files are part of the product.
RUNS WHEN:  engine.review(): change rules once per run, config rules per matching file.
AFFECTS:    Nothing on disk.
CAUTION:    Merge commits skip M1-M2 (spec EC-04). P1 runs only when a PR is being reviewed (ctx.pr_mode).
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

import re
from typing import List

from .config import alias_of, name_hash
from .core import ChangedFile, Commit, Context, Evidence, Finding, RuleBase

FROM_LINE = re.compile(r"^\s*FROM\s+(?P<image>[^\s]+)", re.I)
USER_LINE = re.compile(r"^\s*USER\s+(?P<user>\S+)", re.I)
ENV_LINE = re.compile(r"^\s*-?\s*(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(?P<value>.*)$")
REQUIRED_VAR = re.compile(r"^\"?\$\{\w+:\?")
DOC_PATHS = (".md", ".txt", ".rst")
ROOT_USERS = ("root", "0")


class ChangeRule(RuleBase):
    """WHAT:       base for rules that judge the whole change once (commits, PR body) instead of a file.
    WHY:          the engine calls detect_change() once per run for these.
    RUNS WHEN:    subclassed below.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    kinds = ()
    group = "M"

    def detect_change(self, ctx: Context) -> List[Finding]:
        """WHAT:       the rule's algorithm over ctx.commits / ctx.pr_body.
        WHY:          spec M / P rules.
        RUNS WHEN:    engine.review(), once.
        PARAMS:       ctx: run context.
        RETURNS:      findings.
        TEST:         tests/test_code_standard.py::test_commit_rules_quiet
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        return []

    def at_commit(self, c: Commit, text: str, why: str, fix: str) -> Finding:
        """WHAT:       a finding located at a commit (file "commit <sha7>", line 0).
        WHY:          commits have no file:line; the sha is the location a person can open.
        RUNS WHEN:    detect_change() of commit rules.
        PARAMS:       c: the commit; text: the quoted evidence; why: harm; fix: remedy.
        RETURNS:      the finding.
        TEST:         tests/test_code_standard.py::test_commit_rules_fire
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        loc = f"commit {c.sha[:len('abcdef0')]}"
        return self.make(loc, 0, [Evidence(1, loc, 0, text, "SOURCE")], why, fix)


class CommitSubject(ChangeRule):
    """WHAT:       M1 — the first line is at most commit_subject_max characters and is not a generic word.
    WHY:          spec M1: `git log --oneline` is how people find a change; "update" finds nothing.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "M1"
    title = "commit subject short and specific"
    algorithm = "length + normalised match against generic_subjects"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out = []
        limit, generic = ctx.config["commit_subject_max"], set(ctx.config["generic_subjects"])
        for c in ctx.commits:
            if c.parents > 1:
                continue
            norm = re.sub(r"[^\w\s]", "", c.subject).strip().lower()
            if len(c.subject) > limit:
                out.append(self.at_commit(c, c.subject, f"subject is {len(c.subject)} characters (limit {limit}): "
                                          "cut off in every log view", "shorten it; put detail in the body"))
            elif not norm or norm in generic:
                out.append(self.at_commit(c, c.subject, f"subject {c.subject!r} says nothing about the change",
                                          "say what changed in plain words, e.g. `installer refuses symlinks`"))
        return out


class CommitWhy(ChangeRule):
    """WHAT:       M2 — a commit that changes code (not only tests or docs) has a spec id or a `Why:` line.
    WHY:          spec M2: the reason for a behaviour change must live with the change.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "M2"
    title = "commit gives a spec or a reason"
    algorithm = "file classification + regex commit_why_pattern on the full message"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out = []
        pattern = re.compile(ctx.config["commit_why_pattern"])
        for c in ctx.commits:
            code = [p for p in c.files if not p.endswith(DOC_PATHS) and "tests/" not in p]
            if c.parents > 1 or not code or pattern.search(c.subject + "\n" + c.body):
                continue
            out.append(self.at_commit(c, c.subject, f"commit changes code ({len(code)} file(s)) with no spec id "
                                      "and no `Why:` line: the reason is lost", "add `Why: <reason>` or the spec "
                                      "id (SPEC-...) to the commit body"))
        return out


class ToolTrace(ChangeRule):
    """WHAT:       M3 — commit messages carry no automatic tool trailers (patterns in config).
    WHY:          spec M3: commits are signed by people; tool boilerplate is noise the team asked to keep out.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "M3"
    waivable = False
    title = "no tool trailers in commits"
    algorithm = "regex list tool_trace_patterns"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out = []
        pats = [re.compile(p) for p in ctx.config["tool_trace_patterns"]]
        for c in ctx.commits:
            text = c.subject + "\n" + c.body
            hit = next((m for p in pats for m in [p.search(text)] if m), None)
            if hit:
                out.append(self.at_commit(c, hit.group(0).strip(), "commit carries an automatic tool trailer",
                                          "reword the commit without it"))
        return out


class CommitAuthor(ChangeRule):
    """WHAT:       M4 — every commit author is in allowed_authors (by name, alias or name hash); skipped when the
                  list is empty.
    WHY:          spec M4: a commit under an unknown name cannot be traced to a responsible person.
    RUNS WHEN:    engine.review().
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "M4"
    title = "known commit authors"
    algorithm = "set membership (name, alias, sha256 of name)"

    def detect_change(self, ctx: Context) -> List[Finding]:
        allowed = set(ctx.config["allowed_authors"])
        if not allowed:
            return []
        out = []
        for c in ctx.commits:
            keys = {c.author, alias_of(c.author, ctx.config), name_hash(c.author)}
            if not keys & allowed:
                out.append(self.at_commit(c, f"author {alias_of(c.author, ctx.config)}", "commit author is not in "
                                          "the allowed list", "commit as a listed author, or add the author to "
                                          "standard.json (owner review)"))
        return out


class PrSections(ChangeRule):
    """WHAT:       P1 — the PR description has every section of config pr_sections (what, why, how tested, risk,
                  rollback), matched on heading lines or `Label:` lines.
    WHY:          spec P1: the reviewer decides from the description; a missing section is a missing decision input.
    RUNS WHEN:    engine.review(), when a PR is reviewed.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "P1"
    group = "P"
    title = "PR description complete"
    algorithm = "heading extraction + synonym sets per section"

    def detect_change(self, ctx: Context) -> List[Finding]:
        if not ctx.pr_mode:
            return []
        body = ctx.pr_body or ""
        heads = [ln.strip().lower() for ln in body.splitlines()
                 if re.match(r"^\s*(#+\s|\*\*[^*]+\*\*|[^:]{1,40}:)", ln)]
        missing = [k for k, words in ctx.config["pr_sections"].items()
                   if not any(w in h for h in heads for w in words)]
        if not missing:
            return []
        ev = [Evidence(1, "PR description", 0, f"headings found: {heads or 'none'}",
                       "MISSING")]
        return [self.make("PR description", 0, ev, f"PR description lacks: {', '.join(missing)} — the reviewer "
                          "has to guess", "add a heading for each: What · Why · How tested · Risk · Rollback")]


class ComposeSecret(RuleBase):
    """WHAT:       S9 — in compose / YAML, an added environment entry whose name looks like a secret must be
                  `${NAME:?message}` (required, no default, no literal).
    WHY:          spec S9: an empty or default secret starts the service in an unsafe state without anyone noticing.
    RUNS WHEN:    engine.review(), YAML files.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new
                  2026-12-08 · LilCheesy · CWE and ASVS ids · edit: standard / asvs (spec STD-002 G7)"""
    id = "S9"
    standard = "CWE-1188 (Initialization of a Resource with an Insecure Default)"
    asvs = ("v5.0.0-13.3.1",)  # OWASP ASVS 5.0.0 ids only (CC BY-SA 4.0, see THIRD_PARTY_NOTICES.md)
    group = "S"
    kinds = ("yaml",)
    title = "required secrets in compose"
    algorithm = "line grammar KEY: value / - KEY=value + secret_name_pattern + required-variable form"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        secret = re.compile(ctx.config["secret_name_pattern"])
        for no, text in sorted(f.added.items()):
            m = ENV_LINE.match(text)
            if not m or not secret.search(m.group("key")) or not m.group("value").strip():
                continue
            value = m.group("value").strip()
            if not REQUIRED_VAR.match(value) and not value.startswith("${{"):
                ev = [Evidence(1, f.path, no, f"{m.group('key')}: <value hidden>", "SOURCE")]
                out.append(self.make(f.path, no, ev, f"`{m.group('key')}` is not a required variable: the service "
                                     "can start with an empty or default secret", f"use `${{{m.group('key')}:?set "
                                     f"{m.group('key')}}}`"))
        return out


class DockerImage(RuleBase):
    """WHAT:       O1 — Dockerfile base images have a pinned tag (not `latest`, not missing) and the final stage
                  switches to a non-root USER.
    WHY:          spec O1: `latest` changes under you; root in a container is root on a misconfigured host.
    RUNS WHEN:    engine.review(), Dockerfiles.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    id = "O1"
    group = "O"
    kinds = ("dockerfile",)
    title = "pinned images, non-root user"
    algorithm = "Dockerfile line grammar FROM / USER"

    def detect(self, f: ChangedFile, ctx: Context) -> List[Finding]:
        out = []
        for no, text in sorted(f.added.items()):
            m = FROM_LINE.match(text)
            if m and not _pinned(m.group("image")):
                ev = [Evidence(1, f.path, no, text.strip(), "SOURCE")]
                out.append(self.make(f.path, no, ev, f"image `{m.group('image')}` is not pinned: a rebuild may pull "
                                     "other code", "pin a version tag or a digest"))
        users = [m.group("user") for m in map(USER_LINE.match, f.lines) if m]
        if f.added and (not users or users[-1].split(":")[0] in ROOT_USERS):
            ev = [Evidence(1, f.path, 0, f"USER lines: {users or 'none'}", "MISSING")]
            out.append(self.make(f.path, 0, ev, "container runs as root", "add `USER <non-root>` to the final "
                                 "stage"))
        return out


def _pinned(image: str) -> bool:
    """WHAT:       True for `scratch`, a digest (`@sha256:`), or a tag other than `latest` on the last path part.
    WHY:          O1's definition of a reproducible base image.
    RUNS WHEN:    DockerImage.detect().
    PARAMS:       image: the FROM argument, e.g. `python:3.12-slim` or `registry:5000/app` (port is not a tag).
    RETURNS:      bool.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    if image.lower() == "scratch" or "@sha256:" in image:
        return True
    last = image.split("/")[-1]
    return ":" in last and not last.endswith(":latest")


CHANGE_RULES = [CommitSubject, CommitWhy, ToolTrace, CommitAuthor, PrSections]
RULES = [ComposeSecret, DockerImage]
