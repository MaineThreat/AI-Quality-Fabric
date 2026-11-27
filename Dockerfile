ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md ./
COPY config ./config
COPY src ./src
RUN pip install --no-cache-dir . && useradd -u 10001 -m aiqf && mkdir -p data artifacts reports && chown -R aiqf /app
USER aiqf
# Models are trained and gated at build time so the image never serves an unreviewed model.
RUN python -m aiqf.cli --data /app/data --models /app/artifacts/models --reports /app/reports \
      --ledger /app/artifacts/governance.db build && python -m aiqf.cli --models /app/artifacts/models gate
ENV AIQF_MODEL_DIR=/app/artifacts/models AIQF_REPORTS_DIR=/app/reports AIQF_LEDGER=/app/artifacts/governance.db
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "--factory", "aiqf.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
