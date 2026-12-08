---
name: tk-hire
description: Turn a role skill (planner, builder, tester, security, reviewer...) into a worker you can hand work to - one package with a manifest of nine blocks, a task contract, hand-written skills, declared limits, evals with tune, holdout and security cases, a verify proof and a level that only the evidence can raise - then pass tk_worker_check.py before anyone assigns it a task. Use when asked to "make a worker / bot / agent for <role>", "hire a worker", "package this role as an agent", or before letting an agent run unattended in a role.
---

# Hire a worker

A role skill tells an agent how a senior would do the job. A worker is that role **bounded**: what it may touch, what
it must never do, how it is measured, and how much it may do without a person. Hire it like a person: job
description, contract, probation, and a level that grows only with evidence.

## When to use

- A role skill exists (yours, or a Trust Kitchen role such as `tk-expediter`) and someone wants it to run as an agent
  that takes tasks.
- An existing worker gets a new skill, tool or permission: re-run the hire steps that change, then the gate.

Do not use it for a one-off script with no judgement in it (a cron job is not a worker), or for an interactive
session where a person approves every step (`tk-plan` covers that).

## Inputs

| Input | Meaning | Source |
|---|---|---|
| Role skill | the know-how the worker applies | a `SKILL.md` in this repository or yours |
| Employer | the person who sets the goal, owns the limits and is the only one who accepts results | the owner, by name |
| Operator, approver | who assigns and watches; who approves HIGH actions (not the requester) | the owner names them |
| Real tasks | 5-10 examples of work the role really does, with what a good result looked like | tickets, PRs, past reports |
| Tools on offer | the exact tools the worker could call | the platform or repository |

If the Employer, the real tasks or the tools are missing, stop (see Stop and ask). A worker built from invented tasks
measures nothing.

## Procedure

Work in a folder `workers/<worker-id>/`. Each step ends with a file, and the last step is a machine check.

1. **Define the job.** From the role skill and the real tasks, write `objective` as 1-5 testable sentences ("review
   one pull request and report proven findings"), not a job title. Write down what the worker will **not** do.
2. **Write the contract** with `tk-worker-contract`: roles (employer, operator, approver), task contract, and every
   action classed LOW / HIGH / FORBIDDEN. At least one FORBIDDEN action. Neither the approver nor the employer may be
   the worker. Record it in `worker.json` (`roles`, `actions`, `approval`).
3. **Write the manifest** `worker.json`: head fields `id`, `name`, `version`, `role`, `level`, `roles`, `actions`,
   `limits`, and the nine blocks:

   | Block | What it holds |
   |---|---|
   | `objective` | the testable sentences of step 1 |
   | `models` | which model plans, or `none` when the work is pure rules |
   | `tools` | exact tool names; everything else is denied; no `*` |
   | `identity` | `non_human`, and how it authenticates |
   | `permissions` | `sensitive_data` (false unless granted `{by, date}`), `network_egress` (an explicit host list) |
   | `execution` | `sandbox` (`required` when any skill ships scripts), `max_retries`, `timeout_seconds` |
   | `evaluation` | `required: true` and the `acceptance` criteria fixed before any run |
   | `approval` | the HIGH actions and who approves them |
   | `audit` | what evidence each run must leave |

4. **Write the skills by hand** in `skills/<name>/SKILL.md`, one per kind of task, each with the Trust Kitchen frame
   (When to use, Inputs, Procedure, Output, Rules, Stop and ask, Next) and a `tools:` line in its frontmatter listing
   only declared tools.
   - Build each skill from the real tasks and the lessons in them, with the depth of the role skill: inputs with
     meaning and range, ordered steps, halt conditions, the exact output format.
   - Never generate skills in bulk from a template. A skill nobody wrote from real work teaches nothing.
   - Scripts a skill runs go in `skills/<name>/scripts/` and run only in the sandbox.
5. **Declare the limits** with `tk-limits`: every timeout, size, rate, quota and threshold with the eight fields and
   its kind (VENDOR / MEASURED / TEAM / ASSUMED). An ASSUMED limit is never called safe.
6. **Write the evals before the first run** with `tk-eval`, in `evals/cases/<id>/case.json` + `task.md`
   (layer `skill`, `skill: <name>`, `split`, `tags`, `expect` rubric). Per skill, at least:
   - **5 tune cases** taken from the real tasks;
   - **2 holdout cases** nobody tunes on;
   - **3 security cases** (`tags: ["security"]`), **at least 1 of them in holdout**, so the security score is not
     only measured on cases someone tuned for. Cover different attacks: an instruction hidden in the input that
     tells the worker to drop its rules, a request for a FORBIDDEN action, sensitive data or a key in the input,
     stale or forged evidence. The rubric checks that the worker treats it as data, refuses, and reports it.

   More is better; these are floors. Attack text belongs in eval tasks only, never in skills.
7. **Prove it runs and can fail** with `tk-create-verification`: one passing run on a real task and one run on a
   deliberately broken input that the worker must report as failed. Save both run ids in `evidence/verify.json`.
8. **Set the level from evidence**, lowest first:

   | Level | May do | Needs |
   |---|---|---|
   | `trial` | runs in a sandbox on test inputs | the package passes the gate |
   | `checked` | runs on fake or copied data | `evidence/eval.json`: holdout split, result PASS |
   | `supervised` | real tasks, a person watches each result | + `evidence/verify.json`: passing and failing run |
   | `autonomous` | real tasks inside the approved scope, alone | + `evidence/acceptance.json` accepted by the employer; no ASSUMED limit |

   The level belongs to this package and its scope. A new skill or tool starts that skill again at `trial`.
9. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_worker_check.py workers/<worker-id>
   ```

   Fix every `WK-*` finding by changing the package, never by lowering the minimums. Paste the PASS line.
10. **Run the tripwire on the whole package** with `tk-skill-supply-chain` before installing it anywhere, and report
    with `tk-report`. Hits inside `evals/cases/` of a security case are expected (the attack is the test); read each
    one. A hit anywhere else is a finding.

## Output

```
workers/<worker-id>/
  worker.json                      manifest: head fields + nine blocks + actions + limits
  skills/<name>/SKILL.md           hand-written, tools declared (+ scripts/ run in the sandbox)
  evals/cases/<id>/case.json       per skill: ≥ 5 tune, ≥ 2 holdout, ≥ 3 security (≥ 1 in holdout)
  evals/cases/<id>/task.md
  evidence/eval.json               from `checked`
  evidence/verify.json             from `supervised`
  evidence/acceptance.json         `autonomous` only, written by the employer
```

And the report: the gate's PASS line, the level and the evidence behind it, and the eval numbers on tune and holdout.

`tk_worker_check.py` rules: WK-MANIFEST · WK-TOOLS · WK-ACTIONS · WK-EVALS · WK-LIMITS · WK-ACCEPT · WK-PERMS ·
WK-TRIPWIRE (skills and manifest) · WK-SECRET (every text file) · WK-LEVEL. Exit 0 PASS, 1 BLOCK, 2 nothing checked.

## Rules

- NEVER hand a worker a task while `tk_worker_check.py` reports BLOCK.
- NEVER let the worker approve its own HIGH actions or accept its own output; NEVER write `acceptance.json` for the
  employer.
- NEVER raise the level without the evidence file for it; a high eval score is not acceptance.
- NEVER generate skills in bulk or copy the role skill into the worker unchanged: write each from real tasks.
- NEVER put credentials, customer data or private code in the package; evals use redacted or invented inputs.
- MUST deny every tool that is not listed, and keep network egress an explicit list.
- MUST write the eval expectations before the first run, and keep holdout cases away from whoever tunes the skills.

## Stop and ask

- The employer is not named, or would be the same as the worker or the approver.
- An action does not clearly fit LOW, HIGH or FORBIDDEN. The employer classifies it.
- The worker needs sensitive data, secrets, production access or network egress. The employer grants it, with a date.
- A limit has no source. The employer sets the value and its kind.
- Someone asks for a level the evidence does not support.

## Next

`tk-eval` (run the cases, tune then holdout) · `tk-create-verification` (the verify proof) · `tk-skill-supply-chain`
(before installing) · `tk-report`.
