ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md ./
COPY config ./config
COPY src ./src
RUN pip install --no-cache-dir . && useradd -u 10001 -m aiqf && mkdir -p data artifacts reports && chown -R aiqf /app
USER aiqf
# Models are trained, gated and certified at build time so the image never serves an unreviewed model.
# The certification private key is ephemeral and deleted in the same layer: the image carries only the public
# key, so nothing inside it can mint a certificate. The policy lock must match the policy shipped in the image.
RUN AIQF_CERT_SIGNING_KEY=/tmp/certification_ed25519.pem python -m aiqf.cli --data /app/data \
      --models /app/artifacts/models --reports /app/reports --ledger /app/artifacts/governance.db build \
 && python -m aiqf.cli --models /app/artifacts/models gate \
 && python -m aiqf.cli policy check \
 && rm -f /tmp/certification_ed25519.pem
# The runtime receipt-signing key is NOT in the image: mount it at AIQF_RECEIPT_KEY (the API refuses to start without).
ENV AIQF_MODEL_DIR=/app/artifacts/models AIQF_REPORTS_DIR=/app/reports AIQF_LEDGER=/app/artifacts/governance.db \
    AIQF_RECEIPT_KEY=/run/secrets/receipts/receipts_ed25519.pem
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "--factory", "aiqf.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
