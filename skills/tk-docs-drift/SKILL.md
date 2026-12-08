---
name: tk-docs-drift
description: Keep documentation true to the code - after a change that renames, moves or removes files, scripts, flags or headings, run tk_docs_check.py over every Markdown page, fix each page that names a path, command, flag or link that no longer exists with the smallest edit, never invent a command, URL or version that the code or the change does not show, mark files that will exist as planned, declare installed-layout aliases and other projects' paths in the docs config, and pass the gate. Use when asked "update the docs", "the README is out of date", "check the docs", "broken links", after a rename, or before a release.
---

# Docs that match the code

Documentation that names a command that no longer exists is worse than none: the reader trusts it. This skill
finds every such line by rule and fixes it with the smallest true edit.

## When to use

- A change renamed, moved or removed a file, script, flag, folder or heading.
- Before a release (`tk-release`).
- Someone followed the docs and it failed.

Do not use it to write new documentation from scratch.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| The change | what was renamed, moved or removed | the diff |
| The pages | every Markdown file of the repository | `tk_docs_check.py` finds them |
| The config | installed-layout aliases and other projects' paths | `.trust-kitchen/docs.json` |

## Procedure

1. **Run the gate** over the whole repository:

   ```
   python .trust-kitchen/scripts/tk_docs_check.py
   ```

   It blocks: a backticked path that does not exist (DOC-PATH); a `python <script>.py` command whose script is
   missing or whose `--flag` the script does not define, inside code blocks too (DOC-CMD); a Markdown link to a
   missing file or to an anchor no heading produces (DOC-LINK). It counts, without blocking, what it could not
   check: planned, external and template paths. Exit 2 when there is no Markdown file or the config is invalid.
2. **Classify each finding** before editing:
   - renamed or moved → point to the new name, taken from the diff;
   - removed → remove the sentence or say what replaced it;
   - not built yet → keep it and add `(planned)` on the line, or `new` in the Files table;
   - a path in the user's installed project → add an alias in the config (`{"aliases": {".tool/scripts/":
     "scripts/"}}`); a path in another project → add its prefix to `"external"`.
3. **Edit the smallest thing.** Change the name, not the paragraph. Keep headings; if a heading must change, check
   the links to its anchor (the gate will show them).
4. **Never invent.** A command, URL, flag or version goes into a page only if it appears in the code, the diff or
   the project's own files. When unsure, point to the source ("see `scripts/x.py --help`") instead of guessing.
5. **Re-run the gate** until it passes; report the counts of planned, external and template paths so the reader
   sees what was not checked.

## Output

The edited pages (one small diff per page), the config entries added, and the gate's PASS line with its counts.

## Rules

- NEVER silence a finding by deleting a true sentence; fix the name or mark it planned.
- NEVER invent a command, flag, URL or version.
- NEVER add a prefix to `"external"` for a path that belongs to this repository.
- MUST keep each page's structure and headings unless the change requires otherwise.

## Stop and ask

- A page documents behaviour the code no longer has and nobody knows what replaced it.
- More than half of a page would change: ask the owner whether to rewrite it.

## Next

`tk-pr` · `tk-release` (docs pass before a release) · `tk-learn-rules` (when the same drift keeps returning).
