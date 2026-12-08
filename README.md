<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <img alt="Trust Kitchen" src="assets/banner-light.svg" width="640">
  </picture>
</p>

<h3 align="center">Ship fast. Prove it.</h3>

<p align="center">
  <a href="https://github.com/LilCheesy/Trust-Kitchen/actions/workflows/selfcheck.yml"><img alt="selfcheck" src="https://github.com/LilCheesy/Trust-Kitchen/actions/workflows/selfcheck.yml/badge.svg?branch=main"></a>
  <img alt="license" src="https://img.shields.io/badge/license-MIT-0E9F7E">
  <img alt="skills" src="https://img.shields.io/badge/skills-42-0E9F7E">
  <img alt="agents" src="https://img.shields.io/badge/agents-9-0E9F7E">
  <img alt="install" src="https://img.shields.io/badge/install-npx%20%7C%20python-0E9F7E">
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-0E9F7E">
  <img alt="node" src="https://img.shields.io/badge/node-18%2B-0E9F7E">
</p>

---

Skills that make agent-assisted engineering trustworthy: plan before changing, prove before claiming, review every
change with focused parallel reviewers and a testable merge gate, and turn every repeated mistake into a machine
check. Plain `SKILL.md` folders — they work in any agent that reads skills, and in the rest through `AGENTS.md`.

## How it works

Every change goes around one loop. An agent may write the code; it never grades its own work, and a person always
decides what ships.

```mermaid
flowchart LR
    P["<b>Plan</b><br/>four lines or a spec,<br/>approved first"]
    B["<b>Build</b><br/>red test → green →<br/>clean, approved files only"]
    R["<b>Review</b><br/>machine checks, then<br/>fresh parallel reviewers"]
    G["<b>Merge gate</b><br/>MERGE · CHANGES_REQUESTED<br/>· NEEDS_HUMAN"]
    O["<b>Owner decides</b><br/>reads the evidence,<br/>presses merge"]
    L["<b>Learn rules</b><br/>a repeated mistake<br/>becomes a check"]
    P --> B --> R --> G --> O
    R -->|findings ledger| L
    L -->|new lint / test / CI rule| R
    G -->|changes requested| B
    classDef step fill:none,stroke:#0E9F7E,stroke-width:2px
    classDef person fill:none,stroke:#0E9F7E,stroke-width:3px
    classDef loop fill:none,stroke:#8a939c,stroke-width:1.5px,stroke-dasharray:5 4
    class P,B,R,G step
    class O person
    class L loop
```

Each rule lives in the strongest layer that can hold it. Prose is the weak layer: anything that can be checked by a
machine is moved up, and a person's attention is kept for what nothing else can judge.

```mermaid
flowchart TB
    L1["<b>1 · Code shape</b> — types, boundaries, APIs that make the wrong call impossible"]
    L2["<b>2 · Static checks</b> — compiler, linter, tests, CI: a machine says no every time"]
    L3["<b>3 · Runtime proof</b> — run the real thing, keep the output"]
    L4["<b>4 · Written guidance</b> — skills, rules, AGENTS.md: agents can skip it"]
    L5["<b>5 · A person reading the diff</b> — the scarcest resource"]
    L1 --- L2 --- L3 --- L4 --- L5
    classDef strong fill:none,stroke:#0E9F7E,stroke-width:3px
    classDef mid fill:none,stroke:#0E9F7E,stroke-width:1.5px
    classDef weak fill:none,stroke:#8a939c,stroke-width:1.5px,stroke-dasharray:5 4
    class L1,L2 strong
    class L3 mid
    class L4,L5 weak
```

## Installation

### One command (Node 18+)

Run inside your project:

```bash
npx github:LilCheesy/Trust-Kitchen install
```

The installer asks which agents you use and writes the skills where each one looks for them. Non-interactive:

```bash
npx github:LilCheesy/Trust-Kitchen install --agents claude-code,codex,cursor --yes
```

### Without Node (Python 3.10+)

```bash
git clone https://github.com/LilCheesy/Trust-Kitchen.git
python Trust-Kitchen/installer/install.py install --dir path/to/your/project --agents claude-code,codex
```

### Claude Code plugin (skills only)

```bash
claude plugin marketplace add LilCheesy/Trust-Kitchen
claude plugin install trust-kitchen@trust-kitchen
```

The plugin brings the skills, namespaced as `/trust-kitchen:tk`. It does not add the review scripts or the policy to
your project, so run the installer above once as well (`npx github:LilCheesy/Trust-Kitchen install --agents
claude-code`); `/trust-kitchen:tk setup` reminds you if they are missing.

### Where things go

| Agent | Skills | Type | Also |
|---|---|---|---|
| Claude Code | `.claude/skills/` | `/tk review 42` | reviewer subagent in `.claude/agents/` |
| OpenAI Codex CLI | `.agents/skills/` | `$tk review 42` | `AGENTS.md` |
| Cursor | `.agents/skills/` | `/tk review 42` | `AGENTS.md` |
| Gemini CLI | `.agents/skills/` | `/tk review 42` | `.gemini/commands/tk.toml`, `GEMINI.md`, `AGENTS.md` |
| Windsurf / Devin | `.agents/skills/` | `/tk review 42` | `AGENTS.md` |
| GitHub Copilot | `.github/skills/` | `/tk review 42` | `.github/copilot-instructions.md`, `AGENTS.md` |
| Cline | `.cline/skills/` ¹ | `/tk review 42` | `.clinerules/trust-kitchen.md`, `AGENTS.md` |
| Kiro | `.kiro/skills/` ¹ | `/tk review 42` | `.kiro/steering/trust-kitchen.md`, `AGENTS.md` |
| OpenCode | `.agents/skills/` | `/tk review 42` | `.opencode/commands/tk.md`, `AGENTS.md` |

¹ Skill folder not yet confirmed in that agent's own documentation. The rule file always points the agent at the
skills, so plain-language requests ("tk review 42") work either way.

Every install also adds the review scripts to `.trust-kitchen/scripts/`, the eval runner to `.trust-kitchen/evals/`,
and a default merge policy (auto-merge off) to `.trust-kitchen/policy.json`.

- **Your files are safe.** A file Trust Kitchen did not write is never overwritten: it is skipped and reported. Rule
  files change only inside a marked `trust-kitchen` block. The installer never writes, edits or deletes through a
  symlink, so a link pointing outside your project cannot be used to change files elsewhere.
- **Uninstall removes exactly what was installed**, except files you changed after installing (an edited
  `policy.json`, for example). Those are kept and listed.

### Update, status, uninstall

```bash
npx github:LilCheesy/Trust-Kitchen update       # re-install for the same agents
npx github:LilCheesy/Trust-Kitchen status
npx github:LilCheesy/Trust-Kitchen uninstall    # removes what was installed, keeps what you edited
```

The same commands work with `python installer/install.py <command> --dir <project>`. Pin to a release you have
read before using it in a team (see `tk-skill-supply-chain`).

### First run

Open your agent in the project and type `/tk`. The first time, it sends you to `/tk setup`, which finds your
build, lint and test commands and checks that the review scripts work.

## Using it: one command

Everything starts with `/tk` (`$tk` in Codex). Without a command it shows where the project stands, the next step
and the menu. With a command it runs that skill straight away:

```text
/tk                      status, next step, menu
/tk setup                first-time setup
/tk plan add rate limits four-line plan, then wait for approval
/tk build                red → green → clean, inside the approved files
/tk review               review your local changes
/tk review 42            review pull request 42 and, after you say yes, show it on the PR
/tk code src/billing/    review existing code and rank the fixes worth doing first
/tk secure 42            security review only
/tk learn                turn repeated mistakes into checks
/tk review-slop          any skill works by name, with or without "tk-"
```

Reviews on a pull request are posted as a **comment**, never as an approval: the repository owner reads them and
decides what gets merged.

A review only starts the reviewers the change needs (a docs change does not get a security or performance review),
so small changes stay cheap in time and tokens.

### What `/tk review 42` does

```mermaid
flowchart LR
    PR["<b>Pull request 42</b><br/>diff + description,<br/>read as data"]
    D["<b>Machine checks</b><br/>scanner, build, lint,<br/>type check, tests"]
    RV["<b>Focused reviewers</b><br/>intent · slop · tests ·<br/>security · … in parallel,<br/>each in a fresh context"]
    M["<b>Merge findings</b><br/>only proven ones block<br/>(confidence ≥ 3)"]
    G["<b>Merge gate</b><br/>fixed, tested policy"]
    C["<b>Comment on the PR</b><br/>after you say yes"]
    O["<b>Owner</b><br/>decides"]
    PR --> D --> RV --> M --> G --> C --> O
    D -->|BLOCKER: stop early| G
    classDef step fill:none,stroke:#0E9F7E,stroke-width:2px
    classDef person fill:none,stroke:#0E9F7E,stroke-width:3px
    class PR,D,RV,M,G,C step
    class O person
```

### In CI

The CI template runs the scanner and the merge gate on every pull request, with the tools, config and policy taken
from the **base branch**: a pull request can never change its own judge.

```mermaid
flowchart LR
    PR["<b>Pull request</b><br/>checked out as data"]
    T["<b>Tools from the base branch</b><br/>scanner · gate · policy"]
    CH["<b>Project checks</b><br/>build · lint · tests<br/>(+ optional real run)"]
    S["<b>Scan + gate</b>"]
    RED["<b>Red check</b><br/>BLOCKER or failing checks"]
    NH["<b>Green, needs a person</b><br/>restricted area, heuristic hit,<br/>behaviour not run"]
    MG["<b>Green, MERGE</b><br/>checked, verified, clean"]
    X["<b>Owner label tk:dismiss</b><br/>recorded false alarm"]
    PR --> CH --> S
    T --> S
    S --> RED
    S --> NH
    S --> MG
    X -.->|re-run| S
    classDef step fill:none,stroke:#0E9F7E,stroke-width:2px
    classDef bad fill:none,stroke:#c62828,stroke-width:2px
    classDef mid fill:none,stroke:#d9822b,stroke-width:2px
    classDef side fill:none,stroke:#8a939c,stroke-width:1.5px,stroke-dasharray:5 4
    class PR,T,CH,S,MG step
    class RED bad
    class NH mid
    class X side
```

## Skills

### Start here

| Skill | What it does |
|---|---|
| `tk` | The hub and the one command. `/tk` reads the project state, recommends one next step and shows the menu; `/tk <command> [args]` runs the matching skill directly. |
| `tk-setup` | First-time setup: discovers build / typecheck / lint / test / run commands, records them, sets restricted paths (enforced by the scanner and the merge gate), keeps auto-merge off, and proves the scripts catch a planted problem. |

### Roles

Each role greets you with a menu of codes and routes them to the skills below.

| Skill | Role | Menu |
|---|---|---|
| `tk-head-chef` | Plans and coordinates: restates the goal, sizes the work, slices it into verifiable steps, assigns roles, tracks status. | `PLAN` `SPEC` `SLICE` `STATUS` `HANDOFF` |
| `tk-sous-chef` | Builds: investigates first, red test, smallest green change, clean up, PR. Never reviews its own work. | `INVEST` `BUILD` `PR` `REPORT` |
| `tk-taster` | Proves behaviour by running the real thing; keeps the verification skill; measures every skill. | `VERIFY` `NET` `HARNESS` `EVAL` |
| `tk-inspector` | Defensive security: reviews code, gates findings, checks network egress, vets third-party skills. | `SECURE` `GATE` `NET` `SUPPLY` |
| `tk-expediter` | Decides what ships: full review, PR review shown on the PR, existing-code review, adversarial pass, merge gate verdict. | `REVIEW` `PR` `CODE` `ATTACK` `GATE` `CI` |
| `tk-gardener` | Turns repeated mistakes into machine rules and keeps session state. | `LEARN` `RULES` `HANDOFF` |
| `tk-maitre` | Business analyst: takes the request in the asker's own words, turns it into traced requirements with open questions and graded assumptions, reads it back, checks the change against it. | `ORDER` `TRACE` `SPEC` `CHECK` |
| `tk-kitchen-designer` | Solution architect: frames the decision, compares at least two options with trade-offs and limits, records an ADR that is superseded rather than rewritten, draws the real parts. | `DESIGN` `ADR` `LIMITS` `REVIEW` |
| `tk-runner` | Release: takes merged work to users with a SemVer version, a changelog derived from the commits, a release plan whose rollback was rehearsed, a person's approval and a watched window; rolls back first. | `RELEASE` `GATE` `LIMITS` `CI` |
| `tk-steward` | Operations: runbooks that work under stress, incident response (mitigate first), blameless postmortems with evidence and owned actions, documentation kept true to the code. | `RUNBOOK` `POSTMORTEM` `DOCS` `RETRY` `HANDOFF` |
| `tk-auditor` | Governance: credits for every borrowed idea or copy, packages accounted for, claims backed by evidence, and evidence packs an outsider checks offline; the owner signs and decides. | `NOTICES` `DEPS` `PACK` `EVIDENCE` `CONTRACT` `LIMITS` |

The roles map to the nine roles of a software team. Each row is also what `tk-hire` turns into a worker.

| Team role | Persona | Main skills |
|---|---|---|
| Product / project manager | `tk-head-chef` | `tk-plan`, `tk-spec`, `tk-handoff`, `tk-report` |
| Business analyst | `tk-maitre` | `tk-requirements`, `tk-review-intent` |
| Solution architect | `tk-kitchen-designer` | `tk-design`, `tk-review-architecture`, `tk-limits` |
| Developer | `tk-sous-chef` | `tk-investigate`, `tk-build`, `tk-pr` |
| Test / QA | `tk-taster` | `tk-review-verify`, `tk-review-tests`, `tk-create-verification`, `tk-eval` |
| Security | `tk-inspector` | `tk-review-security`, `tk-sec-finding-gate`, `tk-verify-network`, `tk-dependencies`, `tk-skill-supply-chain` |
| DevOps / release | `tk-runner` (release), `tk-expediter` (review and merge gate) | `tk-release`, `tk-ci`, `tk-merge-gate` |
| Operations / knowledge | `tk-steward` (runbooks, incidents, docs), `tk-gardener` (rules) | `tk-runbook`, `tk-postmortem`, `tk-docs-drift`, `tk-learn-rules`, `tk-handoff`, `tk-error-taxonomy` |
| Governance | `tk-auditor` | `tk-notices`, `tk-audit-pack`, `tk-evidence`, `tk-worker-contract`, `tk-limits`, `tk-hire` |

### Foundation

| Skill | What it does |
|---|---|
| `tk-principles` | The eight working rules every skill assumes: the trust stack, evidence before claims, the author never grades their own work, every correction becomes a rule, small reversible steps, honest numbers, trust before parallelism, design for the least capable contributor. |
| `tk-plan` | Four lines before any change (will do, files, how to check, needs you), explicit approval, and the eight stop points. |
| `tk-evidence` | Evidence levels 0–5 for claims, confidence 1–5 for findings, MEASURED / COMMANDED / ASSUMED labels, "inconclusive" instead of guessing, redaction. |
| `tk-limits` | Every limit declared with owner, value, unit, meaning, source and kind; assumed limits are never called safe. |
| `tk-worker-contract` | Roles, task contract, LOW / HIGH / FORBIDDEN actions, no self-approval, machine score separate from acceptance, explicit sensitive-data access, audit. |
| `tk-hire` | Turns a role skill into a worker you can hand work to: nine-block manifest, contract, hand-written skills, limits, evals (per skill ≥ 5 tune, ≥ 2 holdout, ≥ 3 security with ≥ 1 in holdout), verify proof, a level only evidence raises, and the `tk_worker_check.py` gate (PASS / BLOCK by rule). |
| `tk-error-taxonomy` | Seven failure classes and a retry rule: retry only when nothing has happened yet. |
| `tk-report` | Six-part completion report with how to verify, how to break it, and where it may be wrong. |
| `tk-learn-rules` | Repeated mistakes become the strongest enforceable rule (type, lint, CI, test), proven against the old mistake and proposed as its own PR. |
| `tk-handoff` | Saves just done / next / waiting on / open questions / restart commands so the next session continues. |

### Build

| Skill | What it does |
|---|---|
| `tk-requirements` | Turns a request in someone's own words into `REQ-*.md`: requirements each with the verbatim words they came from, assumptions graded importance × evidence, open questions, glossary; `tk_trace_check.py` blocks a requirement with no source or no criterion, a criterion citing an unknown requirement, a ticked criterion on an open question, and an untested risky assumption. |
| `tk-design` | At least two options with honest trade-offs and limits, a decision by the owner, an ADR in `docs/adr/` that is superseded rather than rewritten, a diagram of the real parts; `tk_adr_check.py` blocks missing sections, single-option decisions, one-way supersede links, a stale index, dead code paths, and an accepted record edited after the fact. |
| `tk-spec` | Spec before code: context, current state with evidence, agent contract, scope, behaviour, edge cases, acceptance criteria with named tests, limits, file list, test plan. |
| `tk-investigate` | Read-only root-cause analysis: reproduce, trace to the first wrong place, test hypotheses, report the fix direction. |
| `tk-build` | Red → green → clean in small steps inside the approved files, with self-scan and the project's checks. |
| `tk-pr` | Small logical commits and a one-minute PR body: what and why, changes, evidence, risk, rollback, not tested. |
| `tk-ci` | Adds the deterministic review and the merge gate to CI, run with tools and policy from the base branch so a PR cannot change its own judge; pinned actions, least privilege, an optional single comment on the PR; owners dismiss false alarms with a `tk:dismiss` label; a clean, checked and verified PR reaches MERGE; proves it fails on a bad PR. |
| `tk-release` | Version by SemVer, `CHANGELOG.md` from the commits, a release plan with steps, a deep health check, a rehearsed rollback (or the owner's waiver), a compatibility or undo line for migrations and a watch window; `tk_release_check.py` blocks a bad changelog, a version going back, an unmarked breaking change, an incomplete plan and an untried rollback. |
| `tk-runbook` | Runbooks with an owner, a verification date and a cadence, seven sections, every command with `Expect:` and `If it fails:`, a dry run before destructive commands; `tk_ops_check.py` blocks what is missing. |
| `tk-postmortem` | Blameless incident review: ordered timeline, causes each with evidence, actions each with owner, due date and ticket; `tk_ops_check.py` blocks blame wording; causes go to `tk-learn-rules`. |
| `tk-docs-drift` | `tk_docs_check.py` checks every Markdown page: paths, `python` commands and their flags, links and anchors must exist; planned, external and template paths are counted, not passed silently; fix with the smallest true edit. |
| `tk-create-verification` | Creates a project `verify-<app>` skill (launch, doctor, drive, evidence, cleanup, feature map) and proves it works and can fail. |

### Review

| Skill | What it does |
|---|---|
| `tk-review` | Entry point: deterministic checks, relevant reviewers in parallel (each fresh), merged proven findings, merge-gate verdict, one-minute report, ledger record. |
| `tk-review-pr` | Reviews a GitHub pull request by number or URL with the full review, then, after you say yes, posts one review on the PR (summary + inline comments) as a comment only. Never approves or merges: the repository owner decides. |
| `tk-review-code` | Reviews existing code (a folder, module or file) with the same reviewers and proof rules, and ranks the five fixes worth doing first. Read-only. |
| `tk-review-deterministic` | Diff scanner (secrets, weakened tests, suppressions, symptom fixes, excuse comments, debug leftovers, dangerous calls, prompt injection, dependencies, size, restricted areas) plus the project's own checks. |
| `tk-code-standard` | Machine-checked code standard on new and changed code: complete comment blocks (parameters match the signature, CHANGED matches git, TEST points at a real test), code rules, commit messages and PR sections. Each rule is a class with a named algorithm, each finding carries its evidence chain and the reason it is wrong, and the verdict comes from a fixed decision tree. |
| `tk-review-intent` | Product and business view: claim vs diff, hidden behaviour changes, acceptance criteria, user impact, business edges, rollout, rollback, cost. |
| `tk-review-architecture` | Data model, impossible states, one owner per state, boundaries, public API, needless layers, migration discipline, idempotency. |
| `tk-review-slop` | Code that hides problems instead of fixing them: symptom fixes, swallowed errors, impossible-state guards, excuse comments, suppressions, copy-paste, dead weight, fake completeness. |
| `tk-review-tests` | Whether tests prove behaviour and whether the safety net was weakened: fail-without-the-change, behaviour over implementation, edges, mocks, determinism. |
| `tk-review-security` | Defensive security review with ten checklists (injection, access control, auth and tokens, SSRF, files and deserialisation, browser, secrets and data, supply chain and infra, LLM and agents, business logic and races), CVSS scoring, sandbox proof. |
| `tk-review-blast-radius` | What breaks outside the diff, and proof of the one fact the change's safety depends on. |
| `tk-review-verify` | Runs the real thing in isolation, compares with the base, returns passed / failed / inconclusive with artifacts. |
| `tk-review-performance` | N+1, unbounded work, quadratic loops, blocking calls, memory growth, cost per request; vets performance claims. |
| `tk-review-data-migration` | Existing data, locking, idempotency, rollback, contract compatibility, personal data. |
| `tk-review-adversarial` | Independent adversaries try to break the change; only reproduced findings survive. |
| `tk-merge-gate` | Fixed, tested merge policy; restricted areas always need a person; auto-merge only on opt-in. |

### Security

| Skill | What it does |
|---|---|
| `tk-sec-finding-gate` | Seven questions every security finding must pass before it may block; downgrade instead of escalate. |
| `tk-verify-network` | Allowlist first, canary secret, sandboxed run with packet capture, scripted check of every destination. |
| `tk-dependencies` | Offline dependency check: pinned or locked, declared packages in the lockfile, licences from an SBOM, the lockfile or installed metadata against the project's policy (copyleft and unknown need an owner decision), locked versions against the OSV advisories you supply; `tk_deps_check.py` blocks, counts what it could not check, and can write a CycloneDX SBOM. |
| `tk-skill-supply-chain` | Vets third-party skills, plugins and MCP servers: pin, tripwire scan, read, list permissions, run isolated, decide. |

### Governance

| Skill | What it does |
|---|---|
| `tk-notices` | Credits every idea and copy taken from outside work: one row per source (link, holder, SPDX licence, commit or date read, idea only or copied), the copyright line and licence text for copies; `tk_notices_check.py` checks the page and, in reverse, every copyright line, SPDX id and "copied from" URL in the code. |
| `tk-audit-pack` | Evidence for outsiders: committed or new files, no secrets, a sha256 manifest tied to the commit and a `SHA256SUMS` any `sha256sum` reads; `tk_audit_pack.py verify` catches changed, missing or extra files and files that differ from the commit; the owner signs. |

### Measure

| Skill | What it does |
|---|---|
| `tk-eval` | Unit tests for skills: measures any skill on cases written in advance (catch rate and false alarms for reviewers, a rubric for the rest), with blind copies, a second judge from another model, a tune set climbed to 10/10 and a holdout set for the honest number. |

### Subagent

| Agent | What it does |
|---|---|
| `tk-reviewer` | Fresh, narrow reviewer that `tk-review` spawns for each parallel reviewer (Claude Code). |

## License

MIT
