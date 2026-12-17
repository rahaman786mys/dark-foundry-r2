# Running Exposure, stage 1

One command builds the image and starts the service on port 8080:

```sh
docker build -t exposure-stage-1 . \
  && docker run --rm -e PORT="${PORT:-8080}" -p "${PORT:-8080}:${PORT:-8080}" exposure-stage-1
```

`PORT` is whatever port you name (default 8080); the service listens on it inside the container.

`GET http://127.0.0.1:8080/health` answers `200 {"status": "ok"}` once the service is ready.
The service needs no outbound network at run time, and takes no manual setup.
