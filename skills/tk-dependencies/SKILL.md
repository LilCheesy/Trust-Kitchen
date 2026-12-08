---
name: tk-dependencies
description: Check third-party packages before they ship - every direct dependency pinned or locked, every declared package present in its lockfile, every licence stated by a file (SBOM, package-lock.json or installed metadata) and allowed by the project's policy or waived by its owner, every locked version compared offline with the OSV advisories you supply, never with flaws remembered or invented; then pass tk_deps_check.py and, when asked, hand over a CycloneDX SBOM. Use when a change touches requirements*.txt, pyproject.toml, uv.lock, poetry.lock, package.json or package-lock.json, when asked "audit dependencies", "licence check", "SCA", "is this package safe", "SBOM", or before a release.
---

# Dependencies you can account for

A dependency is code you did not write, running with your permissions, under a licence you agreed to by
installing it. This skill makes each one answer three questions with a file, not a feeling: which version, which
licence, which known flaws.

## When to use

- A change adds, removes or bumps a package, or touches a lockfile.
- Before a release (`tk-release`), and on a schedule against fresh advisories.
- Someone asks for an SBOM or a licence report.

Do not use it to vet an agent skill, plugin or MCP server: that is `tk-skill-supply-chain`.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| Manifests and lockfiles | what is declared and what is locked | the repository |
| Advisories | known flaws, as OSV records or osv-scanner JSON output | `osv-scanner --format json`, the OSV database export, your CI |
| Licences | which licence each package carries | a CycloneDX SBOM from your build, `package-lock.json`, or installed metadata (`--installed`) |
| Policy | licences the project accepts beyond the permissive ones, and signed exceptions | `.trust-kitchen/licenses.json`, written by the owner |

## Procedure

1. **Get the advisories offline.** Download them in a separate, recorded step (for example
   `osv-scanner --format json -r . > osv.json`, run through `tk-verify-network` when the network is restricted).
   The gate itself never calls the network, so a missing file means "flaws not checked", shown in the counts.
2. **Get the licences from a file.** Use the SBOM your build tool writes, the `license` field of
   `package-lock.json`, or `--installed` in the environment that really ships. Never type a licence from memory or
   guess it from a package name.
3. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_deps_check.py --advisories osv.json --sbom bom.json
   ```

   It blocks: a direct dependency neither pinned exactly nor covered by a lockfile in its folder (DEP-PIN); a
   declared package missing from that lockfile (DEP-LOCK); a licence that is unknown, has no source, or is
   copyleft and not allowed or waived (DEP-LICENSE); a locked version inside an advisory range (DEP-VULN, with
   the advisory id and the first fixed version). It counts, without blocking, what it could not check: packages
   with no licence source, versions it cannot compare, flaws not checked (every package with no pinned or locked
   version, plus every package when no advisory file was given). Exit 2 when there is no manifest or an input file
   is broken.
4. **Fix the cause, not the gate.**
   - DEP-PIN / DEP-LOCK → pin or regenerate the lockfile with the package manager and commit it.
   - DEP-VULN → upgrade to the fixed version and run the tests; if there is no fix, stop and ask (below).
   - DEP-LICENSE → replace the package, or ask the owner. Only the owner allows a licence
     (`{"allow": ["MPL-2.0"]}`) or signs a waiver for one package
     (`{"waivers": {"<package>": "<who>, YYYY-MM-DD — <reason>"}}`). You never write either for them.
5. **Report** the gate's line with its counts, and hand the SBOM (`--sbom-out bom.json`) to whoever asked.

## Licence tiers (default)

| Tier | Licences | Default |
|---|---|---|
| Permissive | MIT, BSD-2-Clause, BSD-3-Clause, 0BSD, Apache-2.0, ISC, PSF-2.0, Zlib, Unlicense, CC0-1.0, BSL-1.0 | pass |
| Weak copyleft | LGPL-*, MPL-2.0, EPL-2.0 | block unless allowed or waived |
| Strong copyleft | GPL-*, AGPL-*, SSPL-1.0, EUPL-1.2 | block unless allowed or waived |
| Unknown | anything else, or no source | block unless waived |

`A OR B` passes when either side passes; `A AND B` needs both; `WITH <exception>` is judged by its base licence.
The tiers are a starting point, not legal advice: the owner decides with whoever handles licences.

## Output

The gate's PASS line with its counts, the changes made (pins, lockfile, upgrades), any owner decisions recorded in
the policy file, and the SBOM when requested.

## Rules

- NEVER report a flaw that is not in a supplied advisory, and never call a package safe because none was found.
- NEVER guess a licence or write an allow entry or waiver yourself.
- NEVER pass an unpinned build by deleting the lockfile check; commit the lockfile.
- MUST show the "not checked" counts next to every PASS.

## Stop and ask

- A flaw has no fixed version, or the fix is a major upgrade.
- A copyleft or unknown licence is needed and nobody has decided.
- A package changed owner, name or download source, or looks like a misspelling of a popular one (not checked by
  the gate).

## Next

`tk-release` (dependencies pass before a release) · `tk-skill-supply-chain` (agent extensions) · `tk-report`.
