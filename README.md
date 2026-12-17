# DARK FOUNDRY

Submission for the **Starfield Labs × BAND Dark Factory Hackathon**, Exposure track.

DARK FOUNDRY is a software factory: four BAND Desktop seats that plan, implement,
independently review and verify a service, one stage at a time. The service under
`stage-N/` is what the factory built. The factory itself is described in
[`FACTORY.md`](FACTORY.md) and [`mandates/`](mandates/).

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | the factory: seats, design choices, costs, failure handling |
| `mandates/` | one mandate per seat, starting with its harness and model |
| `room-1.json` … `room-4.json` | the full BAND room export for each stage's run |
| `usage.json` | tokens the agents used, per model |
| `deck/DARK-FOUNDRY.pdf` | the 7-slide presentation |
| `stage-N/` | the service the factory built at stage N, complete and buildable |

**Video (2:56):** https://youtu.be/vPb0xXTncng — recorded from the Band console and the
repository: the stage-4 room (dispatch, handoff, rejection, fixes, acceptance), the
stage-3 R14 rejection, the repository, and one isolated run where every stage claims its
stage.

Each stage ran in a room of its own, was dispatched once as a human, and had no human
message after that dispatch. The room export for a stage is the record of how that stage
was steered, including the rejections and the commits that answered them.

## What each stage reached

| Folder | What it added | Evidence from the run |
|---|---|---|
| `stage-1/` | catalogue, teams, deployments, scans, export/import, idempotency | Reviewer **149/149**; **9 of 9** seeded quarters beat the specification's starting policy |
| `stage-2/` | ecosystems, release versions, shared slots, yanks and freezes, a dashboard | **56/56**; **13/13** quarters better than the starting policy, mean **−43.5 %**; plan **0.411 s** at the maximum data size |
| `stage-3/` | release requirements, `via`, `as_of` reads, plan rules 3 and 4 | rejected on **R14** at 61.5 s, then **0.844 s** at 1,000 slots; 8 seeds × 3 profiles audited clean |
| `stage-4/` | amendments, withdrawals, late exploits, late scans, known reads, accepted risk | rejected on **R7** and **R5**, then **78/78**; slowest specification-maximum request **0.485 s** of the 1 s limit |

Stage folders are cumulative: `stage-4/` is `stage-3/` carried forward and widened. Nothing
is backported, so the requirement accumulation stays visible in the history.

## Run a stage

Follow the stage's `RUN.md`. For example:

```sh
docker build -t dark-foundry-stage-4 stage-4
docker run --rm -e PORT=8080 -p 8080:8080 dark-foundry-stage-4
```

The service reads `PORT` (default 8080), binds `0.0.0.0`, keeps its state on disk across a
restart of the container, and needs no outbound network at run time.

## Check a stage

```sh
python -m harness run --track exposure --repo . --stage 4 --mode isolated --out /tmp/s4
```

`--mode isolated` runs the build in a network-none container, which is how the stages are
graded. Each stage claims its own stage and no later one.

## How the factory worked

One human message dispatched each stage. From that message until the stage was accepted,
no seat asked a human for anything: the Lead decomposed the specification, handed the
complete specification to the Implementer, and accepted a stage only after the Reviewer had
checked the committed revision with its own tests and the Verifier had walked the delivery
instructions in a clean environment. Seats that stopped without posting were chased by the
Lead, and the room log holds both the chase and the answer.

The run was not clean, and the room logs show that too: a power cut, a room that hit
BAND's 100,000-message ceiling mid-review, and two stage-4 attempts that died before the
third finished. `FACTORY.md` records each failure and the rule that replaced it.
