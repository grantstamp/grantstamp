# Grantstamp registry server
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    GRANTSTAMP_DB=sqlite:////data/grantstamp.db PORT=8000
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
COPY server ./server
# grantstamp (client, Apache-2.0) + grantstamp-server (AGPL-3.0-only)
RUN pip install --no-cache-dir ".[images]" "./server[postgres]" && useradd -m -u 10001 grantstamp && mkdir -p /data && chown grantstamp /data
USER grantstamp
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz')"
CMD ["sh", "-c", "uvicorn --factory grantstamp_server.app:app_factory --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*' --no-access-log"]
