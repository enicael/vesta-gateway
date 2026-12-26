FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    DATABASE_PATH=/data/vesta-gateway.db

WORKDIR /app
COPY app ./app

RUN groupadd --system vesta \
    && useradd --system --gid vesta --home-dir /app vesta \
    && mkdir -p /data \
    && chown -R vesta:vesta /app /data

USER vesta
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read()"

CMD ["python", "-m", "app.server"]
