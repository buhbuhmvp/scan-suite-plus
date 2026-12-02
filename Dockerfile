# Scan Suite+ — container image
#
# Build:  docker build -t scansuiteplus .
# Run:    docker run --rm -p 5000:5000 -v scansuite-evidence:/data/Screenshots scansuiteplus
# Then:   open http://localhost:5000
#
# Notes
#   * chromium is bundled so evidence screenshots render inside the container
#   * runs as a non-root user (uid 10001)
#   * evidence is written to /data/Screenshots (mount a volume to keep it)
#   * HOST=0.0.0.0 so the UI is reachable from outside the container, and the
#     auto-open-browser behaviour is disabled with SCANSUITE_NO_BROWSER=1
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOST=0.0.0.0 \
    PORT=5000 \
    SCANSUITE_NO_BROWSER=1 \
    SCANSUITE_SHOTS=/data/Screenshots \
    CHROME_BIN=/usr/bin/chromium \
    AAPT_PATH=""

# chromium = headless evidence rendering; fonts so non-latin text isn't tofu;
# curl for the healthcheck. --no-install-recommends keeps the image lean.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium \
      ca-certificates \
      fonts-liberation \
      fonts-dejavu-core \
      curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# evidence + logs live outside the app dir so a volume can hold them
RUN mkdir -p /data/Screenshots /data/logs \
 && useradd -m -u 10001 scanner \
 && chown -R scanner:scanner /app /data

USER scanner

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5000/ >/dev/null || exit 1

CMD ["python", "app.py"]
