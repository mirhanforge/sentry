# Sentry — self-hosted vulnerability scanning & fleet monitoring
# Single-stage image: pure-Python app (FastAPI + stdlib networking), no
# Nmap/Scapy/root required. Data lives in /app/data (mount a volume).
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Non-root runtime user; /app/data is the only path that needs to persist.
RUN useradd --create-home --uid 10001 sentry \
    && mkdir -p /app/data \
    && chown -R sentry:sentry /app
USER sentry

EXPOSE 8377
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsk https://localhost:8377/api/health || exit 1

CMD ["python", "sentry.py", "--host", "0.0.0.0", "--port", "8377"]