# Backend API + LangGraph workflow. Build context is the repository root (see docker-compose.yml).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/app backend/app
COPY sandbox/services sandbox/services
RUN useradd --create-home --uid 10001 aegis && mkdir -p /data /runtime && chown -R aegis /app /data /runtime
USER aegis
WORKDIR /app/backend
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
