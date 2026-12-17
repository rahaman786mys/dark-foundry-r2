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
