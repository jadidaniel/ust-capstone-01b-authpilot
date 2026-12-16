# AuthPilot: one image, two processes (API and UI) started as separate containers by docker-compose.yml.
# Nothing here changes the normal local setup (.venv, run_api.ps1, run_ui.ps1).
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    # config comes from the container environment (docker compose passes .env in); never baked into the image
    APP_ENV_FILE=none \
    # writable state lives in one volume, outside the code
    SQLITE_PATH=/var/lib/authpilot/claims_mock.db \
    CHROMA_DIR=/var/lib/authpilot/chroma \
    LOG_DIR=/var/lib/authpilot/logs \
    ADMIN_SETTINGS_PATH=/var/lib/authpilot/runtime/admin_settings.json

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
# run as a non-root user (guardrail startup check reports running_as_root=false);
# the PII vault key file is a symlink into the state volume so it survives rebuilds
RUN useradd --create-home --uid 10001 authpilot \
 && mkdir -p /var/lib/authpilot/runtime /var/lib/authpilot/logs \
 && rm -f /app/data/.vault_key && ln -s /var/lib/authpilot/.vault_key /app/data/.vault_key \
 && chown -R authpilot:authpilot /var/lib/authpilot /app
USER authpilot

EXPOSE 8000 8501
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)" || exit 1
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
