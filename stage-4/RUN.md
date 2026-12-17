# Running Exposure, stage 4

One command builds the image and starts the service on port 8080:

```sh
docker build -t exposure-stage-4 . \
  && docker run --rm -e PORT="${PORT:-8080}" -p "${PORT:-8080}:${PORT:-8080}" exposure-stage-4
```

`PORT` is whatever port you name (default 8080); the service listens on it inside the container.

`GET http://127.0.0.1:8080/health` answers `200 {"status": "ok"}` once the service is ready.
The service needs no outbound network at run time, and takes no manual setup.

The operations dashboard is at `http://127.0.0.1:8080/dashboard`; it needs no token to
load, and reads the fleet only after the ops token is entered.

Stage 4 adds advisory amendments and withdrawals, an exploit flag that can say `since`,
late scans (up to 14 days behind the highest accepted day), reads of what the service knew
with `known` beside `as_of`, accepted risk through `POST /acceptances`, and the stage-3
export in `POST /_test/import`. Stages 1 to 3 continue to apply.

State is an append-only journal at `/app/data/journal.log` inside the container, fsynced
before every response and replayed on startup, so a killed container continues from exactly
the state it answered with. To keep it across a replaced container, mount a volume:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/app/data exposure-stage-4
```

The tests in `tests/` run against a live server:

```sh
python -m unittest discover -s tests -v
```

## Measured

On the largest data volume stage 1 section 2 allows (20 teams, 300 deployments, 100
packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180 days) the slowest
request was `POST /plans` at 0.22 s against the 1 s limit; reset took 0.19 s, export 0.06 s,
import 0.69 s, and 50 reads in flight answered within 0.05 s each. A quarter of 40
deployments, 24 packages, 90 advisories and 40 days lost less than the stage-4 starting
policy on 11 of 16 seed-and-profile pairs (45.9M against 48.9M in total). A killed service
replays its journal to the same `GET /summary`.
