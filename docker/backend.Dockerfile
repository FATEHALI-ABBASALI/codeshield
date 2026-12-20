FROM python:3.12.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN addgroup --system --gid 10002 codeshield \
    && adduser --system --uid 10002 --ingroup codeshield --home /home/codeshield codeshield \
    && mkdir -p /app /data/uploads /data/reports /data/backups /data/scanner_inbox /data/scanner_outbox \
    && chown -R codeshield:codeshield /app /data \
    && chown 10001:10001 /data/scanner_outbox \
    && chmod 0755 /data/scanner_outbox

WORKDIR /app

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=codeshield:codeshield backend/ /app/

USER codeshield
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
