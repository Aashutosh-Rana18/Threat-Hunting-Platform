FROM ubuntu:24.04 AS base
WORKDIR /app
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends python3 ca-certificates curl libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# The installer and its vendored packages stay out of both runtime images.
FROM base AS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && python3 -m venv /build && python3 -m venv --without-pip /opt/venv \
    && /build/bin/python -m pip install --no-cache-dir "pip>=26.2,<27"
COPY requirements.txt .
RUN /build/bin/python -m pip --python /opt/venv install --no-cache-dir -r requirements.txt \
    && /build/bin/python -m pip --python /opt/venv check

FROM base AS runtime
ENV PATH="/opt/venv/bin:$PATH" PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=dependencies /opt/venv /opt/venv
RUN useradd --create-home --uid 10001 thapuser
COPY . .
COPY --chmod=755 entrypoint.sh /app/entrypoint.sh
USER thapuser

FROM runtime AS worker
CMD ["python", "-m", "app.worker"]

FROM runtime AS api
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
    CMD curl -f http://localhost:8000/api/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
# --proxy-headers + --forwarded-allow-ips=172.28.0.10 makes uvicorn trust the
# X-Forwarded-For header, but ONLY when it comes from that one specific IP --
# the fixed address docker-compose.yml assigns to the (optional) Caddy
# reverse-proxy container. This container's port IS exposed directly to the
# host (see docker-compose.yml's backend service, which needs that for the
# default `docker compose up` workflow without Caddy to work at all), so
# trusting X-Forwarded-For from everyone would let anyone bypassing Caddy
# spoof their source IP to defeat slowapi's per-IP rate limiting. Restricting
# the trusted IP to Caddy specifically means: direct callers get rate-limited
# on their real connection IP (forwarded headers from non-trusted peers are
# ignored), and callers going through Caddy also get accurate per-client
# rate limiting, since Caddy is the only thing allowed to set that header.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=172.28.0.10"]

