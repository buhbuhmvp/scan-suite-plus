# Scan Suite+ in Docker

Everything the Windows exe does, in a container: web sweeps, APK analysis, and
code/malware scanning, with evidence screenshots.

## Build

```bash
docker build -t scansuiteplus .
```

The image is `python:3.13-slim` + **chromium** (for evidence screenshots) and
three Python packages (flask, requests, beautifulsoup4). It runs as a
non-root user (uid 10001).

## Run

```bash
docker run --rm -p 5000:5000 \
  -v scansuite-evidence:/data/Screenshots \
  -v scansuite-logs:/data/logs \
  scansuiteplus
```

Then open <http://localhost:5000>.

Or with Compose (also mounts `./samples` read-only for code/APK scanning):

```bash
docker compose up --build
```

## Environment variables

- `HOST` — bind address. Default `127.0.0.1`; the image sets `0.0.0.0` so the
  UI is reachable from outside the container.
- `PORT` — default `5000`.
- `SCANSUITE_NO_BROWSER=1` — don't auto-open a browser (set in the image;
  otherwise nothing would happen in a container).
- `SCANSUITE_SHOTS` — evidence folder. The image uses `/data/Screenshots`, so
  mounting a volume there keeps every capture.
- `CHROME_BIN` — headless browser used to render evidence. The image sets
  `/usr/bin/chromium`.
- `AAPT_PATH` — optional. Path to Android's `aapt` binary for a full manifest
  dump. Without it the APK scanner falls back to string-level manifest parsing
  (still catches debuggable/cleartext/exported/permissions).

## Getting files in and out

**Scan a folder of code:** mount it and enter the in-container path.

```bash
docker run --rm -p 5000:5000 -v /host/myrepo:/samples:ro scansuiteplus
# then in the UI, Code mode → path  /samples
```

**Scan an APK:** mount the folder that holds it, or use the file picker in the
UI (it uploads to the container's temp folder automatically).

```bash
docker run --rm -p 5000:5000 -v ~/Downloads:/samples:ro scansuiteplus
# APK mode → path  /samples/app.apk
```

**Collect evidence:** the captures are PNGs inside `/data/Screenshots` plus an
`index.html` gallery.

```bash
docker cp scansuiteplus:/data/Screenshots ./evidence     # from a running container
docker run --rm -v scansuite-evidence:/data/Screenshots -v "$PWD/evidence":/out \
  --entrypoint sh scansuiteplus -c 'cp -r /data/Screenshots/. /out/'
```

## Health check

The image ships a `HEALTHCHECK` that curls the UI every 30s:

```bash
docker inspect --format '{{.State.Health.Status}}' scansuiteplus   # -> healthy
```

## Networking notes

- From inside the container, `localhost` is the **container**, not your host.
  To scan a service on the host, use `http://host.docker.internal:PORT` on
  Docker Desktop, or `--network host` on Linux.
- DNS-based subdomain enumeration works normally in a container (outbound DNS).
- Scans are read-only probes — they never exploit or modify the target.

## Security posture

- Non-root user, no privileged flags needed.
- The UI binds whatever `HOST` says; only publish the port on networks you
  trust, or bind `-p 127.0.0.1:5000:5000` so it stays local.
- Authorized targets only: the API refuses to start a web sweep unless the
  request carries an explicit authorization confirmation (the UI checkbox).

## Troubleshooting

- **Evidence comes back as HTML, not PNG** — chromium missing or not on
  `CHROME_BIN`. Check with the **Self-test** button in the UI, or
  `docker run --rm --entrypoint chromium scansuiteplus --version`.
- **Build fails at `apt-get install chromium`** — on some architectures
  chromium is not packaged; switch the base image to `debian:bookworm-slim`
  with the same apt line, or drop chromium and accept HTML evidence cards.
- **UI unreachable** — confirm the port mapping (`-p 5000:5000`) and that
  `HOST=0.0.0.0` is set.
