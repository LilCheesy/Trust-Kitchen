---
name: tk-runbook
description: Write and keep runbooks that work for a tired person at 3 a.m., and respond to an incident with one - an owner, a last-verified date and a review cadence, the seven sections (overview, detection, triage, mitigation, verification, escalation, communication), every command with what success looks like and what to do when it fails, a dry run before anything destructive, severity and response times taken from the team's limits, then tk_ops_check.py. Use when asked "write a runbook", "on-call guide", "what do we do when X is down", "incident response", or during an incident.
---

# Runbooks that work under stress

A runbook is read by someone who was asleep five minutes ago. Every step tells them what to type, what they
should see, and what to do when they do not see it.

## When to use

- A service, job or worker runs in production and someone will be woken up for it.
- An incident just happened and the fix was not written down.
- An existing runbook was not verified for longer than its review cadence.

Do not use it to explain a system's design: that is `tk-design`. Do not use it after the incident: that is
`tk-postmortem`.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| The service | what it does, who depends on it | the owner, the code |
| Alerts | what fires and where | monitoring configuration |
| Commands | the real commands, run on a non-production copy | the operator, a rehearsal |
| Severity levels and response times | the team's numbers | `tk-limits` (never invent them) |

## Procedure

1. **Head the file** `docs/runbooks/<service>.md` with `# Runbook: <what is broken>` and three lines:
   `Owner: <team or role>`, `Last verified: YYYY-MM-DD`, `Review every: <N> days`.
2. **Write the seven sections**: `## Overview` (impact, who is affected), `## Detection` (the alert, the
   dashboard), `## Triage` (decide the severity), `## Mitigation` (stop the harm first: roll back, fail over,
   switch off), `## Verification` (how you know it is over), `## Escalation` (who, after how long),
   `## Communication` (who is told, how often).
3. **Number the steps.** Each step that runs a command puts it in backticks and adds two lines under it:
   `Expect: <what you should see>` and `If it fails: <the next thing to do>`.
4. **Preview destructive commands.** Anything that deletes, terminates, truncates, drops or force-pushes gets a
   `Dry run: <command>` line in the same step that shows what would be affected.
5. **Use the team's numbers.** Severity levels, response times and thresholds come from `tk-limits`; a number
   nobody chose is marked ASSUMED and never called safe.
6. **Verify it.** Run the steps on a non-production copy; update `Last verified`. A runbook you did not run is a
   guess.
7. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_ops_check.py docs/runbooks/<service>.md
   ```

   It blocks: no owner, a missing / future / overdue verification, no review cadence (RB-META); a missing section
   (RB-SECTIONS); a step with a command but no `Expect:` or `If it fails:` (RB-STEP); a destructive command with
   no `Dry run:` (RB-DESTRUCTIVE). Exit 2 when there is nothing to check.
8. **During an incident**, follow the runbook, write what you did and when (it becomes the postmortem timeline),
   mitigate before you investigate, and escalate on time. Then hand over to `tk-postmortem`.

## Output

The runbook file and the gate's PASS line; during an incident, the timestamped notes.

## Rules

- NEVER write a command you have not run on a non-production copy; mark it planned if you could not.
- NEVER put a destructive command without its dry run.
- NEVER invent severity levels or response times; take them from the team's limits.
- MUST mitigate first and investigate after during an incident.

## Stop and ask

- The mitigation risks data loss or touches people's safety.
- Nobody owns the service, or the escalation contact is unknown.

## Next

`tk-postmortem` (after an incident) · `tk-limits` · `tk-handoff` (shift change).
