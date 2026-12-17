# DARK FOUNDRY

A four-seat software factory. This document is enough for another team to stand the
factory up. This repository is the factory's second complete run; the first is at
`github.com/rahaman786mys/dark-foundry`.

## Seats

| Seat | Mandate | Harness | Model | Effort | Owns |
|---|---|---|---|---|---|
| Lead | `mandates/lead.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | requirements ledger, assignment, stall detection, integration, final report |
| Implementer | `mandates/implementer.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | the service, one scoped work item at a time |
| Reviewer | `mandates/reviewer.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | independent acceptance tests, rejection, baseline measurement |
| Verifier | `mandates/verifier.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | medium | the user-facing surface, clean-container walkthrough, packaging |

## Stand it up

What another team needs, in order:

1. **Four agents in Band Desktop**, named Lead, Implementer, Reviewer, Verifier. Attach
   each one to the harness and model in the table above, and give each the mandate file
   named after it — the mandate is the seat's system prompt, not a summary of it.
2. **One empty room per stage.** Add the four agents and send nothing yet.
   `band room list`, `band room participants` and `band room send --mention` are enough to
   drive it from a terminal, and the room's ⋮ menu downloads the log afterwards. The
   four agents' "joined the conversation" events carry the room's creation time, so if
   delivery time is measured from the first seat event, create each room just before you
   dispatch it, not all four up front.
3. **One dispatch per stage**, from the human, with a real `@Lead` mention: the working
   folder, the result repository, the stage spec path, the copy-forward rule, the check
   command with a fresh `--out` folder each run, and the ban on a human in the loop. That
   message is the run's only human input. Put the two hard rules in it: *never delete or
   empty a working file before its replacement is written and passes a check*, and *do not
   call tools that return images* when the model is text-only.
4. **Read the room, not the code.** The Lead posts handoffs and acceptance; every seat
   posts its revision, verdict or walk before it stops. If a seat goes quiet, the Lead
   mentions it again; if a room dies, open a fresh room for that stage rather than sending
   a second human message into the dead one.
5. **Check the result the way the judges do**: one isolated run per stage
   (`--mode isolated`, network-none), a `claimed stage: N` in each folder, and no folder
   passing the next stage's suite.

Three notes from this run: the seats' thoughts and tool calls count against BAND's 100,000
messages per room, so even one stage can exhaust a room; a runtime that has been restarted
shows `presence=live` without resuming its turn, so recovery means a fresh room; and a
provider that rejects image inputs kills the turn that first returns an image.

## Design choices and why

- **Four seats, one owner per work item.** The score reads distribution from the room
  log, so every seat has to produce an artefact that changes the work, not a comment.
- **The Lead and the Reviewer never implement.** Separation is what makes a rejection
  real rather than a rubber stamp.
- **The Reviewer re-reads the specification cold and writes its own tests before reading
  the implementation.** Review is decorrelated from authorship.
- **The Verifier owns the user-facing surface.** A separate seat for the interface keeps
  the interface work from queueing behind the service work, and gives the interface a
  seat that is accountable for its states.
- **One seat writes to the result repository at a time.** The Lead sequences the
  work items so two seats never hold the same folder.
- **Posting is part of delivery.** A commit that is not posted in the room has not been
  delivered. The Lead watches for seats that committed but did not post, and asks for
  the revision instead of waiting.
- **Handoffs carry the complete specification and the absolute repository path.** The
  room log is the evidence that the code came out of the band.
- **Each stage is copied forward and widened, never backported.** Requirement
  accumulation stays visible, and no folder is built around a later stage's spec.

## What it cost

- Wall-clock: the four stages took **2 h 02 m, 1 h 06 m, 4 h 31 m and 3 h 19 m** from the
  first commit of the stage to the revision that claimed it — **10 h 58 m** of seat
  time. On the calendar that is one day: the first stage commit at 07:26 and the last
  claim at 22:14 (local), **14 h 48 m**. Measured from the room logs as first-to-last seat
  message it is 15 h 02 m (excluding the four "joined the conversation" events) or
  36 h 58 m (counting them, because all four rooms were created before the run started).
- Model spend per model: one model for every seat,
  `deepseek/deepseek-v4.1-flash-1017-free` (free tier, $0.00).
- Tokens: **1,730,844** output, 15,786,958 input, 512,824,064 cache-read and 15,623,552
  cache-write over **16** seat sessions (`usage.json`).

## How it catches bad work

- **R18, stage 3 — the planner lost to the policy it replaced.** The Reviewer rejected
  `5ea9ab4`: on its own seed × profile matrix **7 of 9 quarters were worse than the
  starting policy** the specification describes (worst: seed 1 standard, 34.32 M against
  28.99 M, −18.4 %). `make_plan` walked one deployment to the end before the next, so a
  lower-weight exposure took a slot before a higher-weight one. The same review reproduced
  a rule-4 search blow-up (the "undertow" graph: over 90 s, `/health` blocked). The
  Implementer's fix `a779c4e` bounded the rule-4 search, pruned infeasible requirements
  and answered `/health` off the lock; `9cd9914` ranked the plan globally and re-walked
  after each add. Plan at full width: 0.2 s at 1,000 slots.
- **D1–D3, stage 4 — a pass is not an accept.** After the isolated harness already
  claimed stage 4 at `9eea7ca`, the Reviewer's 89-check suite rejected it on three
  findings: an acceptance covered days outside its own window (D1), a valid stage-1
  export did not import (D2), and a stage-2 import lost the 14-day scan window (D3).
  `a0ecf34` fixed all three and `10170f9` ported the checks; the same suite then read
  89/89 and the Reviewer accepted.
- **R1 and R18, stage 1.** The Reviewer's cold suite rejected `81ca168` because
  unknown path ids were answered before the body was parsed (422 where the spec puts the
  path id first, 404): fixed at `cd33008`. The same review then rejected `cd33008` on
  R18 — the dense spec-maximum plan took too long — fixed at `acb8028` and `974ad79`
  (1,000-slot plan 0.158 s at the full maximum, 0.069 s export, 0.51 s import).
- **The shipped checks are not the stage.** At stage 1 the sample passed 8/8 while the
  stage-2 probe failed — the expected checkpoint, not the finish; the Reviewer's 240
  checks and two seeded quarters were what accepted it.

## What we tried that failed

- **BAND counts thoughts.** It caps a room at 100,000 messages, and thoughts and tool
  calls count. Stage 3's room reached **99,898** messages right after the `9cd9914` fix:
  the re-review and the acceptance could not be posted. The code is in the repository
  and the isolated run claims stage 3, but the room ends on the Implementer's last
  thought. The first run learned this at stage 3 too.
- **An image tool on a text-only model.** In stage 2 the Verifier called `view_image` on
  a dashboard screenshot; the provider rejected the `input_image` input
  (`invalid_request_error`, json_parse_error) and the turn ended with an error — after
  the Reviewer had already accepted 38/38. A runtime restart and `band runtime interrupt`
  bring `presence=live` and no turn, so the stage-2 room has no Lead acceptance. Stages 3
  and 4 were dispatched with "do not call tools that return images".
- **Presence is not progress.** After the stage-2 crash, every restart brought the seats
  back to `presence=live` and none resumed its turn. Only a fresh room restarts the work.
- **A single large rewrite.** From the first run: the dispatch now says *never delete or
  empty a working file before its replacement is written and passes a check*. It held in
  all four stages: 33 commits, every stage copied forward unchanged first, then widened
  one behaviour at a time.
- **A full rewrite without that rule** (first run, stage 4): the Implementer deleted
  `app.py` to replace it, the replacement never landed, and the folder was unbuildable.

## What was left open in this run

- Stage 2's room ends at the Reviewer's ACCEPT `da683f4` (38/38): the Verifier's walk
  crashed at the image tool and the Lead's closing acceptance never posted.
- Stage 3's room is read-only at 99,898 messages; the last fix `9cd9914` was never
  re-reviewed in the room. My isolated run on it claims stage 3 and fails the stage-4
  probe.
- A known inherited defect, recorded by the Lead and not repaired because those folders
  were frozen: `stage-2/app.py:1079` and `stage-3/app.py:1271` raise `NameError` when
  exporting a state that has a yanked release (the loop binds `_at`, the entry writes
  `day`).
