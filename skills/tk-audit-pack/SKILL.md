---
name: tk-audit-pack
description: Hand evidence to someone outside the team as a pack they can check offline without trusting you - committed or freshly generated files only, no secrets, copied with a MANIFEST.json (commit, date, sha256, size, tracked) and a SHA256SUMS that any sha256sum reads; verify it yourself, then the owner signs SHA256SUMS with their own key; the reader runs verify (with the repository to bind it to the commit). Use when asked "audit pack", "evidence for the auditor / customer", "prove this review happened", "hand over the reports", or before a release that needs a record.
---

# Evidence an outsider can check

A report you send is a claim. A report whose hash the reader can recompute, tied to a commit they can look at and
signed by a person they trust, is evidence.

## When to use

- A customer, auditor or reviewer asks what was checked and with what result.
- A release needs a record of its gates (review, scan, dependencies, notices).

Do not use it to keep evidence inside the team: the ledger and the reports already do that.

## Inputs

- The evidence files: `.trust-kitchen/ledger.jsonl`, SARIF from `tk_sarif.py`, gate outputs, review reports.
- The repository at the commit the evidence describes.
- The owner's signing key (theirs; this skill never sees it).

## Procedure

1. **Commit what describes the code.** Tracked files that differ from the last commit are refused, because the
   manifest would name a commit that does not contain them. Freshly generated reports may stay untracked; the
   manifest marks them `tracked: false`.
2. **Make the pack** into a new or empty folder outside the paths you pack:

   ```
   python .trust-kitchen/scripts/tk_audit_pack.py make --out ../pack-release-1 .trust-kitchen/ledger.jsonl reports
   ```

   It refuses (exit 2) unsafe paths, links, a non-empty output folder, an output inside a packed path and edited
   tracked files. It blocks (exit 1) and writes nothing when a file matches a secret shape.
3. **Verify it yourself** against the repository, then change one byte in a copy of the pack and see it fail:

   ```
   python .trust-kitchen/scripts/tk_audit_pack.py verify ../pack-release-1 --root .
   ```

4. **Ask the owner to sign** `SHA256SUMS` with their own key and tool, and to publish the public key through a
   channel the reader already trusts. The signature covers the manifest, so it covers every file.
5. **Hand over** the pack and the signature. The reader checks the signature with their tool, then runs `verify`
   (with `--root` when they have the repository; without it, the commit is reported as not checked).

## Output

The pack folder, the `make` line, your own `verify` line with `--root`, and who signed `SHA256SUMS`.

## Rules

- NEVER sign for the owner, and never put a private key in the repository or the pack.
- NEVER pack personal or customer data unless the owner and the recipient agreed to it in writing.
- NEVER edit a pack after making it; make a new one.
- MUST report "signature: not checked" and "commit: not checked" when they were not.

## Stop and ask

- A file the recipient needs contains a secret or personal data.
- The evidence describes code that is not committed yet.
- The recipient asks for a format or signature scheme you cannot verify yourself.

## Next

`tk-auditor` (governance menu) · `tk-evidence` (what each claim needs) · `tk-release`.
