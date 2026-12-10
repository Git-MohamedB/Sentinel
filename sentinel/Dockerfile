FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/data \
    && touch /app/data/banned_ips.txt \
    && chown -R sentinel:sentinel /app/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copier tous les fichiers python en lecture seule pour le processus
COPY --chown=root:root *.py ./

USER sentinel

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, sys; ok = 'sentinel.py' in open('/proc/1/cmdline', 'rb').read().decode('utf-8', 'ignore') and os.path.isfile(os.getenv('BANNED_FILE', '/app/data/banned_ips.txt')); sys.exit(0 if ok else 1)"]

CMD ["python", "-u", "sentinel.py"]
