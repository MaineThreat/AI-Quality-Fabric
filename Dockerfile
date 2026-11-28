ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md ./
COPY config ./config
COPY src ./src
RUN pip install --no-cache-dir . && useradd -u 10001 -M -d /nonexistent -s /usr/sbin/nologin aiqf
# Models are trained, gated and certified at build time so the image never serves an unreviewed model.
# The certification private key is ephemeral and deleted in the same layer: the image carries only the public
# key - in /app/trust, OUTSIDE the model tree - so nothing inside it can mint a certificate.
# Ownership (threat model T1/T2): code, models, data, reports and trust anchors are root-owned and read-only to the
# runtime user; the ONLY path it can write is /app/state (governance + receipt databases).
RUN AIQF_CERT_SIGNING_KEY=/tmp/certification_ed25519.pem AIQF_TRUST_DIR=/app/trust \
      python -m aiqf.cli --data /app/data --models /app/artifacts/models --reports /app/reports \
      --ledger /app/state/governance.db build \
 && python -m aiqf.cli --models /app/artifacts/models gate \
 && python -m aiqf.cli policy check \
 && python -c "from pathlib import Path; from aiqf.control import certification; from aiqf.control.signing import Signer; certification.export_public(Signer.load('/tmp/certification_ed25519.pem'), Path('/app/trust/certification_ed25519.pub.pem'))" \
 && rm -f /tmp/certification_ed25519.pem \
 && chmod -R go-w /app \
 && chown -R 10001:0 /app/state && chmod 0770 /app/state && chmod 0660 /app/state/governance.db
USER 10001
# The runtime receipt-signing key is NOT in the image: mount it at AIQF_RECEIPT_KEY (the API refuses to start without).
ENV AIQF_MODEL_DIR=/app/artifacts/models AIQF_REPORTS_DIR=/app/reports AIQF_LEDGER=/app/state/governance.db \
    AIQF_RECEIPTS_DB=/app/state/receipts.db AIQF_TRUST_DIR=/app/trust \
    AIQF_RECEIPT_KEY=/run/secrets/receipts/receipts_ed25519.pem
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "--factory", "aiqf.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
