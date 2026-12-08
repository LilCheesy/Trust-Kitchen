---
name: tk-design
description: Design before building when there is more than one reasonable way - frame the problem from the requirements and the code as it is, lay out at least two options with honest trade-offs and the limits each one needs, decide with the owner, record the decision as an ADR that is never rewritten (supersede it instead), draw the parts as they really exist in code, and pass tk_adr_check.py. Use when asked "design this", "how should we build", "which approach", "write an ADR", "architecture decision", or when tk-spec hits a choice that changes data, boundaries, dependencies or cost.
---

# Design and record the decision

Agents take the first workable path and copy whatever shape is nearby. A design step makes the choice on purpose,
writes down why, and keeps that record honest when the code moves on.

## When to use

- The work has two or more reasonable shapes: a data model, a boundary between modules, a new dependency or
  service, sync versus async, build versus buy.
- The choice is expensive to reverse (data, public API, contracts, infrastructure, money).
- Someone asks "why was it built like this?" and nobody knows.

Do not use it for a choice that is cheap to reverse and local to one function. Decide in the change and move on.

## Inputs

| Input | Meaning | Source |
|---|---|---|
| Requirements | what must be true, with their sources | `REQ-*.md` (`tk-requirements`) or the spec |
| Current shape | the modules, data and boundaries this touches, as they are | the code (read it; cite `file:line`) |
| Constraints and limits | time, cost, scale, regulation, team skills | the owner, `tk-limits` |
| Existing decisions | ADRs already accepted in this area | `docs/adr/` |

## Procedure

1. **Frame the problem** in three lines: what forces a decision now, which requirements drive it (`R-nn`), and
   what is out of scope.
2. **Read the current shape.** List the modules, data and boundaries involved with `file:line`. Check the
   accepted ADRs for this area: a new option must not silently contradict one; if it does, it supersedes it.
3. **Lay out at least two options**, including "change nothing" or "the smallest change" when it is real. For
   each option:

   | Field | Content |
   |---|---|
   | Shape | the parts and how data flows, in 3-5 lines |
   | Meets | which `R-nn` it satisfies, and which it does not |
   | Cost | build effort, run cost, new dependencies (with licence) |
   | Risk | what breaks, how badly, how likely; security and data impact |
   | Reversibility | what it takes to undo after release |
   | Limits | every number it relies on, declared with `tk-limits` (kind: VENDOR / MEASURED / TEAM / ASSUMED) |

   Be honest about the cons of the option you prefer. An option written to lose is not an option.
4. **Test the riskiest unknown cheaply** before deciding when one option depends on it (a spike, a benchmark, a
   query). Record the result as evidence with its level (`tk-evidence`).
5. **Decide with the owner.** Recommend one option with the reason; the owner chooses. The decision is theirs,
   the record is yours.
6. **Write the ADR** `docs/adr/NNNN-short-title.md` (next free number):

   ```markdown
   # NNNN: <decision in a few words>

   Status: Proposed | Accepted | Rejected | Deprecated | Superseded by NNNN
   Date: YYYY-MM-DD
   Supersedes: NNNN            (only when it replaces an older record)

   ## Context
   ## Options
   ### Option A: <name>
   ### Option B: <name>
   ## Decision
   ## Consequences
   ```

   Name the code it governs in backticks (`src/billing/`), so the gate can check the paths still exist. Add a row to
   `docs/adr/README.md` (`| [NNNN](NNNN-short-title.md) | <title> | <status> |`).
7. **Never rewrite an accepted decision.** When it no longer holds, write a new ADR with `Supersedes: NNNN`, and
   change only the old record's Status line to `Superseded by <new>` (and its index row).
8. **Draw what exists.** A diagram (Mermaid) of the parts the decision touches, each box naming the real module or
   path in backticks. Say under it what the picture shows. A box for something not built yet is drawn dashed and
   labelled "planned".
9. **Run the gate:**

   ```
   python .trust-kitchen/scripts/tk_adr_check.py --base <default branch>
   ```

   It blocks: bad file names or numbers (ADR-NAME), missing Status / Date / sections (ADR-SECTIONS), fewer than two
   options (ADR-OPTIONS), an unknown status (ADR-STATUS), one-way supersede links (ADR-SUPERSEDE), an index out of
   step with the files (ADR-INDEX), paths in a live decision that do not exist (ADR-PATHS), and an accepted record
   edited beyond its Status line or deleted (ADR-IMMUTABLE). Exit 2 when the folder does not exist.

## Output

The ADR file and its index row, the diagram, the evidence for the riskiest unknown, and the gate's PASS line. In
the spec, the Files table follows the chosen option.

## Rules

- NEVER present a single option as a decision.
- NEVER edit an accepted ADR beyond its Status line; supersede it.
- NEVER draw a part that does not exist without marking it planned.
- MUST state the cons of the recommended option and the limits it relies on.
- MUST cite `file:line` for every claim about the current shape.

## Stop and ask

- The options differ in cost, risk to people or data, or contracts: the owner decides.
- The best option contradicts an accepted ADR another team owns.
- An option needs a new paid service, a licence that restricts use, or access to sensitive data.

## Next

`tk-spec` (Files and limits follow the decision) · `tk-review-architecture` (checks the built change keeps the
shape) · `tk-build`.
