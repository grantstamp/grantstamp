# Grantstamp registry server
FROM python:3.13-slim

# MALLOC_ARENA_MAX: the C library gives threads allocation arenas of their own, up to eight for each core, and memory
# freed in one is not used in another. The registry works in several threads, and two arenas lowered the peak of its
# largest checks by 60 to 105 MB (0.7.8).
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2 \
    GRANTSTAMP_DB=sqlite:////data/grantstamp.db PORT=8000
WORKDIR /app
# Every dependency is pinned to exact files, checked by hash, as the workflows pin theirs (0.7). So a deploy
# changes what runs only when server/image-requirements.txt changes (scripts/pin_image.py writes it).
COPY server/image-requirements.txt ./
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r image-requirements.txt
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
COPY server ./server
# grantstamp (client, Apache-2.0) + grantstamp-server (AGPL-3.0-only), from this checkout and nothing else.
# pip check stops the build if the pinned files miss anything they need.
RUN pip install --no-cache-dir --no-deps --no-build-isolation . ./server && pip check \
    && useradd -m -u 10001 grantstamp && mkdir -p /data && chown grantstamp /data
USER grantstamp
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz')"
CMD ["sh", "-c", "uvicorn --factory grantstamp_server.app:app_factory --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*' --no-access-log"]
