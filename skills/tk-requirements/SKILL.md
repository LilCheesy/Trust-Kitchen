---
name: tk-requirements
description: Turn a raw request (chat messages, meeting notes, an email, a ticket) into a requirements file the team can build and test against - goal, users, numbered requirements each with the verbatim words they came from, assumptions graded by importance and evidence, open questions tied to requirements, a glossary - then trace every requirement to a spec criterion with tk_trace_check.py. Use when asked "write the requirements", "what does the customer actually want", "user stories", "analyse this request", or before tk-spec on anything someone asked for in their own words.
---

# Requirements from what people said

The most expensive bug is building the wrong thing well. A requirement is only as good as the words it came from,
so every requirement keeps those words next to it.

## When to use

- Someone asked for something in their own words (a message, a call, a meeting) and it is bigger than a four-line
  plan.
- A spec is about to be written and nobody has written down what was actually asked.
- A change is disputed: "that is not what I asked for".

Do not use it for a technical task with no outside asker (a refactor, a dependency bump). `tk-plan` or `tk-spec`
is enough.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| The request | the asker's own words, unedited | chat export, notes, ticket, email |
| The asker | who wants it, and who will use it if different | the request, the owner |
| Current behaviour | what the product does today in this area | the code and the running product (read, do not assume) |
| Constraints already known | dates, budget, regulation, existing contracts | the owner |

## Procedure

1. **Collect the words.** Copy every sentence of the request that asks for, forbids or describes something.
   Keep who said it, where and when. Never paraphrase at this step.
2. **Name the goal and the users.** One sentence: what changes for whom, and how they will know. List each kind
   of user (people and other systems) and what they need.
3. **Write the requirements.** One per behaviour, numbered `R-01`, `R-02`…:
   - `- R-01 <what must be true, testable> — source: "<verbatim words>" (<who, where, date>)`
   - Split "and": one requirement, one behaviour.
   - A requirement must be checkable by a test or a person looking: "fast" is not a requirement, "the export of
     10 000 rows finishes in under 30 s" is.
   - Never add a requirement nobody said. If you think one is needed, write it as an **open question** to the
     asker.
4. **Grade the assumptions.** Everything the request takes for granted becomes a row:
   `| A-01 | <assumption> | <importance H/M/L> | <evidence H/M/L> | <cheapest test> |`.
   - Importance: how badly the work fails if it is wrong. Evidence: how much you actually know.
   - **High importance and low evidence must have a test** (a query, a question, a prototype) before building.
5. **Ask, do not guess.** Every ambiguity is `- Q-01 (R-02) <question> — status: OPEN`. When answered, change it
   to `ANSWERED: <answer> (<who, date>)` and update the requirement. Ask the asker, not a colleague's guess.
6. **Glossary.** Every business word that could mean two things ("account", "order", "active") gets one line.
   Use the same word everywhere after that.
7. **Hand over to the spec.** With `tk-spec`, write the acceptance criteria. Each criterion names the
   requirement(s) it proves in its line, for example `- [ ] AC-03 ... (R-02) (`test_x`)`. Criteria that prove no
   requirement (edge cases, technical guards) are fine; they show up as "untraced" so the reader sees them.
8. **Run the trace gate:**

   ```
   python .trust-kitchen/scripts/tk_trace_check.py REQ-<AREA>-<nnn>.md SPEC-<AREA>-<nnn>.md
   ```

   It blocks: a requirement without a source quote (TR-SOURCE) or without a criterion (TR-UNCOVERED), a
   criterion citing a requirement that does not exist (TR-UNKNOWN), a ticked criterion whose requirement still has
   an open question (TR-OPEN), a high-importance low-evidence assumption with no test (TR-ASSUME), duplicates
   (TR-DUP), and a file with no requirement (TR-EMPTY, exit 2). Fix the documents, never the gate.
9. **Read it back to the asker** in their language: the goal, each requirement in one line, the open questions.
   Their "yes, that is it" is recorded in the file's log.

## Output

```markdown
# REQ-<AREA>-<nnn>: <title>

Status: DRAFT | CONFIRMED (by <asker>, <date>)

## Goal
## Users
## Requirements
- R-01 <testable behaviour> — source: "<verbatim>" (<who, where, date>)
## Assumptions
| Id | Assumption | Importance | Evidence | Test |
|---|---|---|---|---|
## Open questions
- Q-01 (R-01) <question> — status: OPEN | ANSWERED: <answer> (<who, date>)
## Glossary
## Log
```

## Rules

- NEVER write a requirement without the words it came from.
- NEVER resolve an open question yourself; the asker answers it.
- NEVER tick a criterion whose requirement still has an open question.
- MUST keep the asker's words verbatim, in their language, even when the rest of the file is in another.
- MUST keep private or customer data out of the quotes: redact names and numbers that are not needed.

## Stop and ask

- Two askers want contradicting things: the owner decides, both quotes stay in the file.
- The request implies a safety, legal, money or personal-data rule nobody stated.
- An assumption of high importance cannot be tested cheaply.

## Next

`tk-spec` (criteria citing R-nn) · `tk-design` (when there is more than one way to build it) · `tk-review-intent`
(later, checks the change against these requirements).
