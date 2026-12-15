FROM python:3.11-slim

LABEL org.opencontainers.image.title="FlareTracer" \
      org.opencontainers.image.description="Passive-first Cloudflare origin candidate discovery and authorized verification" \
      org.opencontainers.image.version="5.0.2" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLARETRACER_CACHE=/tmp/flaretracer-cache

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY flaretracer.py ./
RUN pip install --no-cache-dir ".[pdf,sign]" \
    && useradd --create-home --shell /usr/sbin/nologin flaretracer \
    && mkdir -p "$FLARETRACER_CACHE" \
    && chown -R flaretracer:flaretracer /app "$FLARETRACER_CACHE"

USER flaretracer
ENTRYPOINT ["flaretracer"]
CMD ["--help"]
