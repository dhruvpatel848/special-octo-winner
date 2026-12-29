FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EMBER_WORKSPACE_IMAGE=1
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/app backend/app
# Python import dependency only. No sandbox container or service is started.
COPY sandbox/services/svc.py sandbox/services/svc.py
COPY scripts/storage.py backend/storage.py
RUN useradd --create-home --uid 10001 aegis && mkdir -p /data && chown aegis /data && chmod 0700 /data
USER aegis
WORKDIR /app/backend
EXPOSE 8000
CMD ["python", "storage.py", "serve"]
