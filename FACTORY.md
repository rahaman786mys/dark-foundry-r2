# DARK FOUNDRY

A four-seat software factory. This document is enough for another team to stand the
factory up.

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
2. **One empty room per stage.** Add the four agents to the room and send nothing yet.
   `band room list`, `band room participants` and `band room send --mention` are enough to
   drive it from a terminal, and the room's ⋮ menu downloads the log afterwards.
3. **One dispatch per stage**, from the human, with a real `@Lead` mention: the working
   folder, the result repository, the stage spec path, the copy-forward rule, the check
   command with a fresh `--out` folder each run, and the ban on a human in the loop. That
   message is the run's only human input.
4. **Read the room, not the code.** The Lead posts handoffs and acceptance; every seat
   posts its revision, verdict or walk before it stops. If a seat goes quiet, the Lead
   mentions it again; if a room dies, open a fresh room for that stage rather than sending
   a second human message into the dead one.
5. **Check the result the way the judges do**: one isolated run per stage
   (`--mode isolated`, network-none), a `claimed stage: N` in each folder, and no folder
   passing the next stage's suite.

Two notes from this run: the seats' thoughts and tool calls count against BAND's 100,000
messages per room, so one room per stage is not optional; and a runtime that has been
restarted shows `presence=live` without resuming its turn, so recovery means a fresh room.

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

- Wall-clock: the four stages took **1 h 15 m, 51 m, 7 h 55 m and 1 h 59 m** from the
  first commit of the stage to the revision that claimed it — **11 h 59 m** of seat
  time. On the calendar that spans **2 days 2 h 32 m**, because each stage waited for a
  human to open its room, and two stage-4 rooms died before the third finished.
- Model spend per model: one model for every seat,
  `deepseek/deepseek-v4.1-flash-1017-free` (free tier, $0.00).
- Tokens: **2,307,821** output, 16,336,486 input, 630,780,672 cache-read and 16,127,232
  cache-write over **27** seat sessions (`usage.json`).

## How it catches bad work

- **R14, stage 3.** The Reviewer rejected `91d9e96` because the plan answered in
  **61.5 s** at 1,000 slots and **105.2 s** at 500 slots against a 1 s limit — the
  starting policy had no index, and no shipped test asks for the maximum data volume.
  The Implementer committed `6c0d0ac`, which brings the same two cases to **0.844 s** and
  **0.656 s**. That rejection is the difference between a stage that scores and a stage
  that is silently zero.
- **R7, stage 4.** The Reviewer rejected `c426b67` with its own probe: a day-3 severity
  amendment followed by a day-4 ranges-only amendment made `GET /exposures?as_of=4` and
  `?as_of=5` report `fix_by` 90 — the published severity — where the severity in force
  was 95, so the answer had to be 7. `as_of=3` was right, which located the bug in the
  fold step. `3645771` folds every amendment up to the moment; the same probe then read
  90 / 7 / 7 / 7 / 180 down the ladder.
- **R5, stage 4.** The same review found `"since": null` accepted where the specification
  requires `422`. Fixed in `b55c569`, one requirement per commit, each with the check that
  proved it.
- **R17 and R32, stage 1.** The Reviewer's cold suite rejected `c89b45d` because a used
  `Idempotency-Key` was answered before the body was validated, and because a
  present-but-empty `after` did not behave like an absent one. Both changed in `9325943`.
- **D1, stage 1.** The Verifier's clean-room walk rejected `e95ac4f`: `POST /scans`
  answered with the record as it was *before* the scan. Fixed in `9325943` and re-walked.

## What we tried that failed

- **One room for all four stages.** It works until the room hits BAND's ceiling of
  100,000 messages — thoughts and tool calls count — and stage 3's room went read-only in
  the middle of its review. The fix was one room per stage, each dispatched once, with the
  previous stage's folder copied forward.
- **A single large rewrite.** In the second stage-4 room the Implementer deleted
  `stage-4/app.py` to replace it with a new engine, and the thousand-line replacement never
  landed; the folder was unbuildable and the seats went dormant. The retry dispatch added
  *never delete or empty a working file before its replacement is written and passes a
  check*, and stage 4 then arrived as five small commits, each with its own check.
- **Restarting a dead runtime.** After a power cut, `band restart` brought every seat back
  to `presence=live` and not one of them resumed its turn; the seats were live and silent
  for hours. Presence is not progress. Only a fresh room restarted the work.
- **Mandates v1.** They described the seats but not the failure mode. v2 added *posting is
  delivery* and made the Lead chase a silent owner; v3 added the latency margin at the
  specification's maximum size and the ban on silent stops. The mandates in this repository
  are v3, which is the version that ran.
