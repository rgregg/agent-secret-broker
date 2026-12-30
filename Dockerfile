# syntax=docker/dockerfile:1
# Stage 1: fetch the official native Bitwarden CLI, pinned by version + SHA-256 per architecture
# (bump all three together; the sha256 of bw-linux-<version>.zip and bw-linux-arm64-<version>.zip from the
# cli-v<version> release, also shown as each asset's `digest` by the GitHub API). TARGETARCH is set by buildx.
FROM python:3.12-slim AS bw
ARG TARGETARCH
ARG BW_VERSION=2026.9.1
ARG BW_SHA256_AMD64=84289eaf59d691f04242605112f21b00e8dba65acdedbc60dde001a2860f2097
ARG BW_SHA256_ARM64=c451c773378a6f1f041ea26568a897b285a8656bee16a16e4914ce9e40fb7c79
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) zip="bw-linux-${BW_VERSION}.zip"; sum="${BW_SHA256_AMD64}" ;; \
      arm64) zip="bw-linux-arm64-${BW_VERSION}.zip"; sum="${BW_SHA256_ARM64}" ;; \
      *) echo "no Bitwarden CLI build for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates; \
    curl -fsSL -o /tmp/bw.zip "https://github.com/bitwarden/clients/releases/download/cli-v${BW_VERSION}/${zip}"; \
    echo "${sum}  /tmp/bw.zip" | sha256sum -c -; \
    unzip -q /tmp/bw.zip -d /out && chmod 0755 /out/bw

# Stage 2: runtime (Python + the pinned web-push dependencies + the bw binary + the OpenSSH client programs
# the broker drives for remote commands: `ssh`, `ssh-agent`, `ssh-add`; it still runs as `nobody`)
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client tzdata \
 && rm -rf /var/lib/apt/lists/*
COPY --from=bw /out/bw /usr/local/bin/bw
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY secret_broker ./secret_broker
# /data is the one place the broker writes. Created here, owned by nobody, so a fresh named volume mounted on it
# starts out writable (Docker copies the ownership of the image's directory into an empty named volume). A bind
# mount keeps the host directory's own ownership, as before. /proxy is the quick start's shared volume with Caddy
# (deploy/quickstart/compose.yaml).
RUN mkdir -p /data /proxy && chown 65534:65534 /data /proxy && chmod 0700 /data && chmod 0755 /proxy
VOLUME ["/data"]
EXPOSE 8800 8801
# Build info, reported by GET /v1/status so a deploy can be verified remotely.
ARG GIT_SHA=unknown
ARG BUILD_TIME=unknown
ENV BROKER_GIT_SHA=$GIT_SHA BROKER_BUILD_TIME=$BUILD_TIME
USER nobody
# /healthz answers only loopback / the container's own address: "ok", or 503 "stuck" while a lock every request
# needs has been held for 30 s. A compose file's own healthcheck replaces this one.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8800/healthz', timeout=3)"]
CMD ["python", "-m", "secret_broker"]
