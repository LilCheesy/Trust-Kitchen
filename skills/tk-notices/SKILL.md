---
name: tk-notices
description: Credit every idea and every copy taken from someone else's work, and prove the credit page is complete - one table row per source with its link, holder, SPDX licence, the commit or date read and exactly one kind of use ("Idea only" or **copied**), a section naming the holder, the copyright line and licence text for every copy, no copy under a licence that forbids it here, and nothing in the code (copyright lines, SPDX ids, "copied from <url>") that the page leaves out; then tk_notices_check.py. Use when a change copies, ports, vendors or adapts outside code, rules, text or data, when asked "third-party notices", "attribution", "credit", "licence of what we copied", or before a release.
---

# Notices that are complete

Permissive licences ask for one thing in return: keep the notice with the copy. Ideas need no licence, but naming
where they came from is how a reader checks the claim "nothing was copied".

## When to use

- A change takes anything from outside: code, regular expressions, rule lists, text, data, test cases.
- A change adds a file with someone else's copyright line or an SPDX header.
- Before a release.

Do not use it for packages installed by a package manager: that is `tk-dependencies`.

## Inputs

| Input | Where it comes from |
|---|---|
| Source | the repository or page you read, and the commit or the date you read it |
| Licence | the source's own licence file or page, read at that version (never from memory) |
| Holder and copyright line | the source's licence file or file headers, at that version |
| What you took | your diff |

## Procedure

1. **Decide the kind of use** before writing anything.
   - *Idea only*: you read it and wrote your own code or words. Nothing of theirs is in the repository.
   - ***copied***: any of their code, text, patterns or data is in the repository, even translated or trimmed.
2. **Add one row** to the table of `THIRD_PARTY_NOTICES.md`:

   | Column | Write |
   |---|---|
   | Project | `[name](https://…) (holder)` |
   | Licence | one SPDX id, for example `MIT`, `Apache-2.0`, `CC-BY-3.0`; for a dual licence, the one you use |
   | Version read | `` commit `<hash>` `` or `site text, read YYYY-MM-DD` |
   | What was used | starts with `Idea only, …` or contains `**copied**`, then what, and which files use it |

3. **Add or extend a section** (`## <name> — <licence>`) that names the project and the holder. For a copy, put
   the holder's copyright line exactly as written by them and the licence text (MIT, BSD, ISC: the full text;
   Apache-2.0: the licence notice; CC BY: the licence link), and say what you changed.
4. **Keep provenance in the code honest.** When a file says where it came from, write it as
   `copied from <url>` (or adapted / ported / vendored / taken from) so the gate can match it to a row.
5. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_notices_check.py
   ```

   It blocks NOT-ROW (an incomplete row), NOT-CREDIT (an idea with no section naming project and holder),
   NOT-TEXT (a copy without the copyright line and the licence text in its own section), NOT-SHARE (a copy under a
   copyleft, share-alike, non-commercial or unknown licence) and NOT-UNLISTED (a file whose copyright line, SPDX id
   or source URL the page does not cover). It does not check that the commit exists upstream or that the licence
   column is true: you read those at the source.
6. **Fix the cause**: complete the row or section, or remove the copied material and keep the idea.

## Output

The new or corrected rows and sections, and the gate's PASS line.

## Rules

- NEVER write a licence, holder or copyright line you did not read at the source and version named.
- NEVER call something "Idea only" when any of its text or patterns are in the repository.
- NEVER copy under a licence the gate calls NOT-SHARE without the owner's written decision.
- MUST keep the holder's copyright line unchanged when you copy it.

## Stop and ask

- The source has no licence, or its licence is copyleft, share-alike or non-commercial and you need a copy.
- The source asks for something beyond a notice (a NOTICE file to reproduce, a trademark rule, a citation).
- You cannot tell whether what you wrote is your own or a close paraphrase.

## Next

`tk-auditor` (governance menu) · `tk-dependencies` (installed packages) · `tk-release` (credits before a release).
