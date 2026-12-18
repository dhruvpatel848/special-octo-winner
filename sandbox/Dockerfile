# One image for all five disposable sandbox services (stdlib only, no third-party packages).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /svc
COPY services/svc.py svc.py
RUN useradd --create-home --uid 10002 svc
USER svc
EXPOSE 8080
ENTRYPOINT ["python", "-I", "svc.py", "--host", "0.0.0.0", "--port", "8080"]
