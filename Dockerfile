FROM python:3.11-slim

LABEL maintainer="huzaifa818" \
      org.opencontainers.image.title="FlareTracer" \
      org.opencontainers.image.description="Cloudflare origin IP discovery (authorized only)" \
      org.opencontainers.image.version="3.0.0" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY flaretracer.py .

RUN useradd -m -s /bin/bash tracer \
    && chown -R tracer:tracer /app
USER tracer

ENV CLOUDFAIL_CACHE=/tmp/flaretracer-cache

ENTRYPOINT ["python", "flaretracer.py"]
CMD ["--help"]