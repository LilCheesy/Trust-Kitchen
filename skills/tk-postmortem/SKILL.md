---
name: tk-postmortem
description: Turn an incident into lasting change without blaming anyone - a timeline from the notes and logs in time order, impact in numbers, root causes found by asking why until the cause is a condition the team controls, each with evidence, action items each with an owner, a due date and a ticket, lessons, then tk_ops_check.py (blame wording blocks) and hand the repeating causes to tk-learn-rules. Use after an incident, an outage, a near miss, a rollback, a security event, or when asked "postmortem", "incident review", "root cause analysis", "what went wrong".
---

# Postmortems that change something

People make mistakes because the system lets them. A postmortem finds the conditions that allowed the mistake and
changes them, with evidence and owners, so the same incident cannot happen the same way again.

## When to use

- An incident affected users, data or money, or a release was rolled back.
- A near miss that could have been serious.
- The same kind of failure happened twice.

Do not use it while the incident is still open: that is `tk-runbook`.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| Timeline | what happened when | incident notes, logs, alert history, chat |
| Impact | who and how much | metrics, support tickets |
| Changes | what was deployed or changed around the time | git log, deploy log, `tk-release` plans |

## Procedure

1. **Open** `docs/postmortems/YYYY-MM-DD-<short-name>.md` with `# Postmortem: <title>` within two working days,
   while memory is fresh.
2. **Timeline** (`## Timeline`): one line per event, `- YYYY-MM-DD HH:MM <what happened>`, in time order, from
   the logs and notes rather than memory.
3. **Summary and impact** (`## Summary`, `## Impact`): what broke, for how long, for whom, in numbers.
4. **Root causes** (`## Root causes`): ask "why" until the answer is a condition the team can change (a missing
   test, check, limit, alert or guard), not a person. Each cause is a numbered item with an `Evidence:` line (a
   log, a diff, a metric, a query).
5. **Action items** (`## Action items`): a table `| Action | Owner | Due | Ticket |`; prefer actions that make the
   failure impossible or caught by a machine over "be more careful".
6. **Lessons** (`## Lessons`): what the team now knows, including what went well.
7. **Blameless wording.** Describe conditions, not people: never "human error", "fault of", "careless", "should
   have known", or "caused by @someone".
8. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_ops_check.py docs/postmortems/<file>.md
   ```

   It blocks: a missing section (PM-SECTIONS); fewer than two time-stamped entries or entries out of order
   (PM-TIMELINE); a root cause without `Evidence:` (PM-EVIDENCE); no action table, or a row without owner,
   ticket or a real due date (PM-ACTIONS); blame wording (PM-BLAME).
9. **Feed the rules.** A cause that a check could catch goes to `tk-learn-rules`; a runbook that failed goes back
   to `tk-runbook`.

## Output

The postmortem file, the gate's PASS line, the tickets for every action, and the rules proposed to
`tk-learn-rules`.

## Rules

- NEVER name a person as a cause.
- NEVER write a cause without evidence.
- NEVER leave an action without an owner, a due date and a ticket.
- MUST prefer an action that a machine enforces over an action that asks people to remember.

## Stop and ask

- The incident involved personal data, money or safety: the owner decides who is told and how.
- The evidence is missing or was deleted.

## Next

`tk-learn-rules` · `tk-runbook` · `tk-report`.
