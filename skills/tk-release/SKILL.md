---
name: tk-release
description: Release a merged change on purpose - choose the version by SemVer (breaking changes raise the major number, or the minor one below 1.0.0), move the Unreleased changelog entries under the new version, write a release plan with scope, steps, a deep health check, a rollback command that was actually rehearsed (or an owner waiver on the record), a compatibility or undo line for every migration, and a watch window, then pass tk_release_check.py and get a person's approval before anything ships. Use when asked "release this", "cut a version", "deploy to production", "write the changelog", "plan the rollback", or before tagging a version.
---

# Release with a way back

Most failed releases were not wrong code; they were releases nobody could undo, or that nobody was told about. A
release here is a written plan, a tried rollback and a changelog a user can trust.

## When to use

- Merged work is about to reach users: a tag, a package publish, a production deploy.
- A version number has to be chosen.
- Someone asks "can we roll this back?" and nobody knows.

Do not use it for a change that is not merged yet. `tk-review` and `tk-merge-gate` come first.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| The last release | the git ref users run today | tags, the deploy log, the owner |
| The changes since | merged commits and PRs | `git log <last release>..HEAD` |
| The version file | `package.json`, `pyproject.toml` or `VERSION` | the repository |
| Environments | where it is rehearsed and where it ships | the owner, the deploy docs |
| Limits | watch window, error and latency thresholds | `tk-limits` (the project's own numbers) |

## Procedure

1. **List what changed** since the last release from the commits and PRs, not from memory. Mark each breaking
   change: a commit `type!: ...` or a `BREAKING CHANGE:` footer, or any removed or renamed public behaviour.
2. **Choose the version** by SemVer: breaking → major (below 1.0.0: minor), new behaviour → minor, fixes only →
   patch. Never reuse or lower a version.
3. **Write the changelog.** In `CHANGELOG.md` (Keep a Changelog), move the `## [Unreleased]` entries under
   `## [X.Y.Z] - YYYY-MM-DD`, newest first, grouped as Added / Changed / Deprecated / Removed / Fixed / Security.
   Each breaking entry starts with `BREAKING:` and says what users must do.
4. **Write the plan** `docs/releases/X.Y.Z.md`:

   ```markdown
   # Release X.Y.Z
   ## Scope
   ## Steps          (each command in backticks, in order)
   ## Health check   (a deep check: it proves the dependencies answer, not only that the process is up)
   ## Rollback
   `<command that returns users to the last release>`
   Rehearsed: YYYY-MM-DD — <what happened, on which environment>
   ## Watch          (signals and a time window, e.g. error rate and p95 latency for 60 min)
   ```

5. **Rehearse the rollback** on a non-production environment and write the `Rehearsed:` line with the real
   result. If it cannot be rehearsed, only the owner may sign `Waiver: <who>, YYYY-MM-DD — <reason>`; you never
   write a waiver for them.
6. **Migrations.** If the release changes a migration, make it backward compatible (old code keeps working on the
   new schema) and say so with `Backward compatible: <why>`, or give the way back with `Undo: <command>`.
   Destructive steps (drop, not-null) wait until no running version needs the old shape.
7. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_release_check.py --base <last release>
   ```

   It blocks: a missing or malformed changelog, a version with no entry, dates in the future, sections out of
   order (REL-CHANGELOG); a version going back or a base it cannot read (REL-VERSION); a breaking commit with no
   `BREAKING` line or without the right version bump (REL-BREAKING); a plan that is missing, incomplete, for
   another version or with no watch window (REL-PLAN); a rollback with no command, no past rehearsal with a
   result, a failed rehearsal, or an incomplete waiver (REL-ROLLBACK); a migration with no compatibility or undo
   line (REL-MIGRATION). Exit 2 when there is no version file. Fix the release, never the gate.
8. **Ask for approval.** A person approves the release with the plan and the gate's PASS line in front of them.
   You do not deploy, tag or publish without that approval.
9. **Watch and record.** During the watch window compare the signals with the limits. Write the outcome under the
   plan (`Result: shipped | rolled back — <evidence>`). If a signal crosses its limit, roll back first and
   investigate after (`tk-investigate`, `tk-error-taxonomy`).

## Output

The changelog section, the release plan with its rehearsal line, the gate's PASS line, the approval, and the
recorded result after the watch window.

## Rules

- NEVER ship without a rollback command that was rehearsed, or a waiver the owner wrote.
- NEVER write a changelog from memory; derive it from the commits since the last release.
- NEVER lower or reuse a version number.
- NEVER deploy, tag or publish without a person's approval.
- MUST mark every breaking change in the changelog and in the version number.

## Stop and ask

- The rollback cannot be rehearsed, or the rehearsal failed.
- A migration cannot be made backward compatible.
- The release touches restricted areas (auth, money, personal data, hardware) or has no owner on watch.

## Next

`tk-report` (what shipped, with evidence) · `tk-learn-rules` (when a release went wrong, make it impossible next
time) · `tk-handoff`.
