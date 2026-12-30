# syntax=docker/dockerfile:1
# The ASB push relay: one image for Google Cloud Run, Cloudflare Containers or any container host.
# Build from this directory:  docker build -t asb-relay relay/
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# A fake APNs for the local stack (compose.yaml), never deployed.
FROM base AS fake-apns
COPY requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY devtools ./devtools
# Named volumes take these owners on first mount, so the unprivileged user can write them.
RUN mkdir -p /certs /devstate && chown 65534:65534 /certs /devstate
USER 65534:65534
CMD ["python", "devtools/fake_apns.py", "--port", "8443", "--cert-dir", "/certs"]

# The relay (the default target: the last stage).
FROM base AS relay
COPY asb_relay ./asb_relay
ARG GIT_SHA=unknown
ENV RELAY_GIT_SHA=$GIT_SHA PORT=8080
USER 65534:65534
EXPOSE 8080
# Cloud Run and Cloudflare probe /v1/health themselves; this is for compose and plain Docker.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/v1/health'%os.environ.get('PORT','8080'),timeout=2)"]
# exec form: python is PID 1 and gets SIGTERM directly (graceful shutdown in aiohttp's run_app).
CMD ["python", "-m", "asb_relay"]
