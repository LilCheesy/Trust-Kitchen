# Changelog

All notable changes to Trust Kitchen are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). `scripts/tk_release_check.py` checks this file.

## [Unreleased]

### Added
- Governance role: `tk-auditor` persona, `tk-notices` skill and `tk_notices_check.py` (credit rows, copyright
  line and licence text for copies, licences that allow copying, and a reverse check of copyright lines, SPDX ids
  and "copied from" URLs in the code), `tk-audit-pack` skill and `tk_audit_pack.py` (sha256 manifest tied to a
  commit, `SHA256SUMS`, offline verify).
- `tk-dependencies` skill and `tk_deps_check.py`: offline dependency check (pins, lockfiles, licences
  against a project policy with owner waivers, locked versions against supplied OSV advisories) and a
  CycloneDX SBOM.
- Operations role: `tk-steward` persona, `tk-runbook`, `tk-postmortem` and `tk-docs-drift` skills,
  `tk_ops_check.py` (runbooks and blameless postmortems) and `tk_docs_check.py` (paths, commands, flags and links
  in every Markdown page).
- Release role: `tk-runner` persona, `tk-release` skill and `tk_release_check.py` (changelog, version, release
  plan, rehearsed rollback or owner waiver, migrations, breaking changes); this changelog.
- Requirements and design roles: `tk-maitre`, `tk-kitchen-designer`, `tk-requirements`, `tk-design`,
  `tk_trace_check.py` (requirements traced to spec criteria) and `tk_adr_check.py` (decision records); a map of
  the nine team roles in the README.
- `tk-hire` skill and `tk_worker_check.py`: a worker package is checked for its manifest, tools, actions, limits,
  permissions, evals (with security cases in tune and holdout), acceptance and level.
- Vendor secret rules imported from gitleaks into `scripts/secret_rules.json`.
- CWE and OWASP ASVS 5.0 ids on security rules and findings.
- Labelled review comments, with praise only from measured facts (`tk_comments.py`).
- Incremental re-review: scope since the last review and compare findings (`tk_rereview.py`).
- Spec criteria check for a change (`tk_spec_check.py pr`).
- SARIF 2.1.0 export for the code standard, the diff scan and review findings (`tk_sarif.py`).
- Security API rules S11-S22 with an import resolver; third-party notices.
- Code standard checker with rule classes and a decision tree, then rules in phases: S1, D1, D3, D4, N3, T2; the
  taint engine with S3, S5P, S6, S7, S8; tenant filter, fail-closed flags, schema changes, list limits, queries in
  loops, resource close, money as float; public-standard rules (PEP 8 names, encoding, tests reach changes,
  hermetic tests, pinned dependencies and licences, documented environment, accessibility, hard-coded hosts,
  inline colours); commit and PR rules M5-M9, P2-P4, P8, P9 and an action guard for commit, push and merge.
- CI: the owner can dismiss false alarms with a `tk:dismiss` label, opt-in `ci_major_blocks`, and a verify step
  that lets clean PRs reach MERGE.
- Principles: flag language escape hatches, the shortest path must be the right path, design for the least
  capable contributor.
- README diagrams for the work loop, trust layers, PR review and CI.

### Fixed
- The code standard runs when git `user.name` is not set.
- Schema reader ignores SQL comments and reads RLS enabled in a loop over an array.
- Two false alarms found by the history backtest: throwaway underscore names, documentation pages judged as UI.
- Uninstall removes the bytecode the installed scripts produced.

### Security
- The installer refuses to write or delete through symlinks; a public self-check workflow runs on Linux and
  Windows.

## [0.3.0] - 2026-11-21

### Added
- First public version: skills for planned, proven and reviewed agent work, one `/tk` command for every agent,
  and an installer for the supported agent tools.
