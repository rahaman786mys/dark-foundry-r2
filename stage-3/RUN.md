# Running Exposure, stage 3

One command builds the image and starts the service on port 8080:

```sh
docker build -t exposure-stage-3 . \
  && docker run --rm -e PORT="${PORT:-8080}" -p "${PORT:-8080}:${PORT:-8080}" exposure-stage-3
```

`PORT` is whatever port you name (default 8080); the service listens on it inside the container.

`GET http://127.0.0.1:8080/health` answers `200 {"status": "ok"}` once the service is ready.
The service needs no outbound network at run time, and takes no manual setup.

The operations dashboard is at `http://127.0.0.1:8080/dashboard`; it needs no token to
load, and reads the fleet only after the ops token is entered.

Stage 3 adds `requires` on releases, `via` on exposures, plan rules 3 and 4 with
requirements, and `as_of` reads of deployments, exposures and the summary. `POST
/_test/import` still takes a stage-1 or stage-2 export.

The plan's rule-4 set search is bounded (20,000 states per plan, 2,000 per exposure); if
that bound is reached the plan spends its remaining slots on upgrades rule 3 allows rather
than claim no set is left.
