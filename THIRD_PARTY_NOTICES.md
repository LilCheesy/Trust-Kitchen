# Third-party notices

Trust Kitchen's code review rules S11–S22 (`scripts/tk_review_engine/rules_sec2.py`) were designed after reading
the projects below. **No source code was copied.** What was taken: which Python APIs are dangerous, which
argument makes them safe, and the weakness ids (CWE) they map to. The detection algorithms (import resolver,
taint worklist, destination-name check) are this project's own.

| Project | Licence | Version read | What was used |
|---|---|---|---|
| [Bandit](https://github.com/PyCQA/bandit) (PyCQA) | Apache-2.0 | commit `cc4f8e86a50b` | Idea only, code not copied: lists of dangerous calls and imports (B102, B202, B301, B303–B307, B311, B313–B320, B323, B324, B501, B506, B701, B703) as rule ideas for S11–S15, S18, S20–S22 |
| [CodeQL](https://github.com/github/codeql) Python queries (GitHub) | MIT | commit `244584034808` | Idea only, code not copied: query ideas and sink / sanitiser shapes for S11, S12, S13, S16 (full and partial SSRF), S17, S18, S19, S20, S21 |
| [Conventional Comments](https://gitlab.com/conventionalcomments/conventionalcomments.gitlab.io) (Paul Slaughter) | CC-BY-3.0 | site text, read 2026-12-07 | Idea only, text not copied: label names (`issue`, `question`, `suggestion`, `nitpick`, `praise`) and the idea of decorations such as `blocking` / `non-blocking`, used by `scripts/tk_comments.py` |
| [Google engineering practices](https://github.com/google/eng-practices) (Google) | CC-BY-3.0 | commit `3bb3ec25b3b0` | Idea only, text not copied: marking comment severity (optional / nit) and of saying what was done well, used by `scripts/tk_comments.py` |
| [wshobson/agents](https://github.com/wshobson/agents) (Seth Hobson) | MIT | commit `01dd4a3` | Idea only, text not copied: the ADR life cycle (Proposed → Accepted → Deprecated / Superseded / Rejected) and "supersede, do not edit, an accepted record", from the `architecture-decision-records` skill, used by `skills/tk-design` and `scripts/tk_adr_check.py`; and from `changelog-automation` and `deployment-pipeline-design`: Keep a Changelog with SemVer and marked breaking changes, a rollback that also covers migrations (additive migrations, an undo script); used by `skills/tk-release` and `scripts/tk_release_check.py`; and from `incident-runbook-templates` and `postmortem-writing`: a step with its check and its fallback, a dry run before destructive commands, last-verified and owner metadata, blameless reviews whose causes carry evidence and whose actions carry owners; used by `skills/tk-runbook`, `skills/tk-postmortem` and `scripts/tk_ops_check.py`; and from `deps-audit` and `security-dependencies`: a licence report that sends unknown licences to a person, flaws reported per package with the advisory id and the fixed version, an SBOM; used by `skills/tk-dependencies` and `scripts/tk_deps_check.py`; and from `signed-audit-trails-recipe`: evidence an outsider verifies offline with exit codes 0 / 1 / 2, a deliberate one-field change that must fail verification, and a signing key that is never committed; used by `skills/tk-audit-pack` and `scripts/tk_audit_pack.py` |
| [awesome-claude-code-subagents](https://github.com/VoltAgent/awesome-claude-code-subagents) (VoltAgent) | MIT | commit `ed74d11` | Idea only, text not copied: grading assumptions by importance and evidence and testing the important, weakly evidenced ones first, from `assumption-mapping`; used by `skills/tk-requirements` and `scripts/tk_trace_check.py`; and from `docs-drift-editor`: never invent a command, URL or version the change does not show, make the smallest edit, keep headings and their anchors; used by `skills/tk-docs-drift` |
| [gitleaks](https://github.com/gitleaks/gitleaks) (Zachary Rice) | MIT | commit `5f6ec56cfa6f` | Vendor secret rules of `config/gitleaks.toml` (regex, keywords, entropy, allowlists) **copied** into `scripts/secret_rules.json`, Go regex syntax translated to Python with the same meaning; used by `scripts/tk_scan.py` and rule C9 |

## Bandit — Apache License 2.0

Copyright Hewlett-Packard Development Company, L.P. and the Bandit authors (PyCQA), as stated in the
headers of the Bandit files read (e.g. `bandit/blacklists/calls.py`: "Copyright 2016 Hewlett-Packard Development
Company, L.P."). Bandit ships no NOTICE file at that commit.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance
with the License. You may obtain a copy of the License at <http://www.apache.org/licenses/LICENSE-2.0>.
Unless required by applicable law or agreed to in writing, software distributed under the License is
distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

Changes: no Bandit file is included; rule ideas were re-expressed as new code.

## CodeQL — MIT License

Copyright (c) 2006-2025 GitHub, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of
the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
IN THE SOFTWARE.

## wshobson/agents and awesome-claude-code-subagents — MIT License

Copyright (c) 2024 Seth Hobson · Copyright (c) 2025 VoltAgent. Only ideas were used (no text or code copied); the
MIT permission notice of both projects is the same as the CodeQL text above.

## SARIF export

`scripts/tk_sarif.py` gives some rules a `security-severity` score. Each score is the `@security-severity` value
of the matching CodeQL Python query at commit `244584034808` (MIT, see above); the rule-to-query table is in that
file. Trust Kitchen did not measure these scores itself.

## gitleaks — MIT License

`scripts/secret_rules.json` contains rules copied from gitleaks `config/gitleaks.toml` at commit `5f6ec56cfa6f`.
Changes: the generic rule `generic-api-key` and one path-only rule were left out; a rule was kept only when it catches
every sample of its own shape and raises no new alert on real diffs or on the data file itself (211 of 222 rules kept);
two Go regex forms were rewritten for Python with the same meaning (`\z` → `\Z`, a mid-pattern `(?i)` → `(?i:…)`).
The licence text also travels inside the data file.

```
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Review comment labels — Creative Commons Attribution 3.0

- Conventional Comments, © 2025 Paul Slaughter, licensed under CC BY 3.0.
- Google engineering practices documentation, by Google, licensed under CC BY 3.0.

Licence text: <https://creativecommons.org/licenses/by/3.0/>.

Changes: no text from either work is included. Trust Kitchen uses the label names and the ideas listed in the table
above; the mapping from severity and confidence to a label, the praise rules and all wording are Trust Kitchen's
own.

## Data formats — OSV, CycloneDX, SPDX ids

`scripts/tk_deps_check.py` reads advisories in the [OSV schema](https://ossf.github.io/osv-schema/) (and the JSON
output of osv-scanner), reads and writes [CycloneDX](https://cyclonedx.org/) 1.5 JSON, and names licences by
[SPDX license identifiers](https://spdx.org/licenses/). Only the published formats and identifiers are followed: no
schema file, advisory data or licence text is included. The licence tiers are Trust Kitchen's own default.

## Weakness ids — CWE

Rule `standard` fields and the `cwe` field of findings name ids from the [CWE list](https://cwe.mitre.org/), used as
identifiers only (no CWE text is included).

CWE™ is a trademark of The MITRE Corporation. Copyright © The MITRE Corporation. CWE is used under its Terms of Use
(<https://cwe.mitre.org/about/termsofuse.html>): a non-exclusive, royalty-free licence to use CWE for research,
development and commercial purposes.

## Verification requirement ids — OWASP ASVS 5.0.0

Rule `asvs` fields and the `asvs` field of findings name requirement ids of the
[OWASP Application Security Verification Standard](https://github.com/OWASP/ASVS) version 5.0.0 (May 2025), in the
form the project asks for (`v5.0.0-<chapter>.<section>.<requirement>`). Only the ids are used, as references; no
requirement text is included and the standard is not adapted.

OWASP ASVS is a work of the OWASP Foundation and the ASVS project contributors, licensed under Creative Commons
Attribution-ShareAlike 4.0 International (<https://creativecommons.org/licenses/by-sa/4.0/>).

Which rule names which id is Trust Kitchen's own judgement. A check with no closely matching requirement names none.
