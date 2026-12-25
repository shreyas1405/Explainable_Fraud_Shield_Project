# Targets: api (default) and dashboard. Both run as uid 10001 and work with a read-only root filesystem.
FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
WORKDIR /app

FROM base AS api-deps
COPY requirements-api.txt .
RUN python -m venv --without-pip /venv && pip --python /venv/bin/python install -r requirements-api.txt

FROM base AS dashboard-deps
COPY requirements-dashboard.txt .
RUN python -m venv --without-pip /venv && pip --python /venv/bin/python install -r requirements-dashboard.txt

# Synthetic demo history, so the payment rules have a profile to compare with
FROM base AS demo-data
COPY src src
COPY scripts scripts
RUN mkdir data && python scripts/bootstrap_data.py

FROM base AS runtime
RUN pip uninstall -y pip
ENV PATH=/venv/bin:$PATH

FROM runtime AS dashboard
COPY --from=dashboard-deps /venv /venv
COPY src/data src/data
COPY dashboard dashboard
USER 10001:10001
ENV HOME=/tmp STREAMLIT_BROWSER_GATHER_USAGE_STATS=false
EXPOSE 8501
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=2)"]
CMD ["streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]

FROM runtime AS api
COPY --from=api-deps /venv /venv
COPY start_server.py .
COPY src src
COPY frontend frontend
COPY models models
# Kept outside models/, so a changed models mount cannot bring its own hashes
COPY models/models.sha256 models.sha256
COPY --from=demo-data /app/data/user_history_USR0001.json /app/data/voice_calls.json data/
RUN mkdir /state && chown 10001:10001 /state
USER 10001:10001
ENV FRAUD_SHIELD_DB=/state/alerts.db
VOLUME /state
EXPOSE 8010
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8010/health', timeout=2)"]
CMD ["sh", "-c", "(cd models && sha256sum -c --strict --quiet ../models.sha256) && exec python start_server.py"]
