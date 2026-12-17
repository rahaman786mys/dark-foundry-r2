# DARK FOUNDRY

Submission for the **Starfield Labs × BAND Dark Factory Hackathon**, Exposure track.

DARK FOUNDRY is a software factory: four BAND Desktop seats that plan, implement,
independently review and verify a service, one stage at a time. The service under
`stage-N/` is what the factory built. The factory itself is described in
[`FACTORY.md`](FACTORY.md) and [`mandates/`](mandates/).

This is the factory's **second complete run** (17 December 2026); the first is kept at
`github.com/rahaman786mys/dark-foundry`.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | the factory: seats, design choices, costs, failure handling |
| `mandates/` | one mandate per seat, starting with its harness and model |
| `room-1.json` … `room-4.json` | the full BAND room export for each stage's run |
| `usage.json` | tokens the agents used, per model |
| `deck/DARK-FOUNDRY.pdf` | the 7-slide presentation |
| `stage-N/` | the service the factory built at stage N, complete and buildable |

Each stage ran in a room of its own, was dispatched once as a human, and had no human
message after that dispatch. The room export for a stage is the record of how that stage
was steered, including the rejections and the commits that answered them.

**Video (2:58):** https://youtu.be/GRUjeA28GV0 — recorded from the Band console and the
repository: the stage-4 room (dispatch, handoff, rejection, fix, acceptance, clean walk,
final report), the stage-3 room (R18), the repository, one isolated run, and what went
wrong and what it cost.

## What each stage reached

| Folder | What it added | Evidence from the run |
|---|---|---|
| `stage-1/` | catalogue, teams, deployments, scans, plans, summary, export/import, idempotency | Reviewer **240/240**; two seeded quarters 41–50 % below the starting policy; 1,000-slot plan **0.158 s** at the specification maximum; Lead accepted `974ad79` |
| `stage-2/` | ecosystems, version orders, shared slots, yanks and freezes, a dashboard | Reviewer **38/38**, **12/12** quarters below the ecosystem-aware policy, worst request **32 ms**; Reviewer accepted `da683f4` |
| `stage-3/` | release requirements, `via`, `as_of` reads, plan rules 3 and 4 | rejected on **R18** (7 of 9 quarters worse than the starting policy) → global ranked walk, bounded rule-4 search; plan **0.2 s** at 1,000 slots; isolated run claims stage 3 at `9cd9914` |
| `stage-4/` | amendments, withdrawals, late exploits, late scans, known reads, acceptances, failed upgrades, imports | rejected on **D1–D3**, then **89/89**; 67-request clean walk; slowest specification-maximum request **0.25 s** of the 1 s limit; Lead accepted `10170f9` |

Stage folders are cumulative: `stage-4/` is `stage-3/` carried forward and widened. Nothing
is backported, so the requirement accumulation stays visible in the history.

Two rooms end early for operational reasons the repository does not hide: stage 3's room
reached BAND's 100,000-message ceiling after its final fix, so the re-review could not be
posted; stage 2's Verifier crashed on an image tool call (text-only provider) after the
Reviewer's accept, so no Lead acceptance follows. Both stages are still claimed by an
isolated run.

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

The run was not clean, and the room logs show that too: stage 3's room hit BAND's
100,000-message ceiling mid-review, and stage 2's Verifier died on an image call to a
text-only model before the Lead could close the stage. `FACTORY.md` records each failure
and the rule that replaced it.
