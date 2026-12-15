FROM python:3.11-slim

LABEL org.opencontainers.image.title="FlareTracer" \
      org.opencontainers.image.description="Passive-first authorized origin exposure and DNS intelligence" \
      org.opencontainers.image.version="4.0.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLARETRACER_CACHE=/tmp/flaretracer-cache

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY flaretracer.py flaretracer_core.py _version.py ./
RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin flaretracer \
    && mkdir -p "$FLARETRACER_CACHE" \
    && chown -R flaretracer:flaretracer /app "$FLARETRACER_CACHE"

USER flaretracer
ENTRYPOINT ["flaretracer"]
CMD ["--help"]
