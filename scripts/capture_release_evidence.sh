#!/usr/bin/env bash
# Reproducible visual evidence for a release, captured from the RUNNING compose deployment.
#
#   aiqf init-secrets && docker compose up -d --build api      # stack up (API ready on :8000)
#   scripts/capture_release_evidence.sh docs/img/release-0.1    # run as the operator (the user who ran init-secrets)
#
# Captures UI screenshots, then performs a real backup -> post-backup revocation -> restore drill with the CLI
# (recording its output), renders that output, screenshots the verification console after the restore, and writes
# MANIFEST.json with the source commit, app version and a SHA-256 for every image.
set -euo pipefail
OUT="$(realpath -m "${1:-docs/img/release-0.1}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export BASE_URL="${BASE_URL:-http://localhost:8000}" NO_PROXY="${NO_PROXY:-localhost,127.0.0.1}"
export AIQF_E2E_KEYS="${AIQF_E2E_KEYS:-$ROOT/secrets/api_keys.local.json}"
export SOURCE_COMMIT="${SOURCE_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
export APP_VERSION="$(curl -sf "$BASE_URL/openapi.json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["info"]["version"])')"
EV="$(mktemp -d)"
AIQF=(python3 -m aiqf.cli --models artifacts/models --ledger state/governance.db)
mkdir -p "$OUT" && rm -f "$OUT"/*.png "$OUT/.sources.json"

(cd e2e && node capture.mjs ui "$OUT")
RELEASED=$(python3 -c "import json;print(json.load(open('$OUT/.seed.json'))['released'])")
KEY() { python3 -c "import json;print(json.load(open('$AIQF_E2E_KEYS'))['$1']['key'])"; }

{
  echo "\$ aiqf backup create --out state/backups --receipts-db state/receipts.db"
  "${AIQF[@]}" backup create --out state/backups --receipts-db state/receipts.db | tee "$EV/create.json"
  BK=$(python3 -c "import json;print(json.load(open('$EV/create.json'))['path'])")
  echo; echo "\$ aiqf backup verify $(basename "$BK")      # independent anchor: secrets/trust/receipt_keyring.json"
  "${AIQF[@]}" backup verify "$BK" | python3 -c 'import json,sys;r=json.load(sys.stdin);print(json.dumps({k:r[k] for k in ("valid","backup_id","receipts","integrity","authenticity")},indent=2))'
  echo "$BK" > "$EV/backup_path"
} > "$EV/backup.txt" 2>&1

# A security decision made AFTER the backup point: revoke the released decision's receipt.
curl -sf "$BASE_URL/v1/receipts/$RELEASED/revoke" -H "X-API-Key: $(KEY executive)" -H 'Content-Type: application/json' \
  -d '{"reason":"Release 0.1 drill: decision withdrawn after the backup point"}' > "$EV/revoke.json"
BK=$(cat "$EV/backup_path")
{
  echo "\$ curl -X POST /v1/receipts/$RELEASED/revoke      # made AFTER the backup was taken"
  python3 -c "import json;r=json.load(open('$EV/revoke.json'));print(json.dumps({k:r[k] for k in ('revoked_receipt_id','receipt_id')},indent=2))"
  echo; echo "\$ docker compose stop api && aiqf backup restore $(basename "$BK") --by ops.oncall"
  docker compose stop api >/dev/null 2>&1
  "${AIQF[@]}" backup restore "$BK" --by ops.oncall --receipts-db state/receipts.db | python3 -c '
import json,sys
r=json.load(sys.stdin)
keep=("restored","recovery_receipt_id","rto_seconds","inv1_monotonic_security_state","receipt_revocations_carried_forward","certificate_revocations_merged","receipts_after_backup_point","valid")
print(json.dumps({k:r[k] for k in keep},indent=2))'
  docker compose start api >/dev/null 2>&1
  for i in $(seq 1 30); do curl -sf "$BASE_URL/ready" >/dev/null && break; sleep 2; done
  echo; echo "\$ curl /v1/receipts/verify      # after restore"
  curl -sf "$BASE_URL/v1/receipts/verify" -H "X-API-Key: $(KEY auditor)" | python3 -c "
import json,sys;v=json.load(sys.stdin);print(json.dumps({'valid':v['valid'],'receipts':v['receipts'],'still_revoked':'$RELEASED' in v['revoked_receipts']},indent=2))"
} > "$EV/restore.txt" 2>&1

(cd e2e && node capture.mjs cli "$OUT" "$EV" && node capture.mjs manifest "$OUT")
rm -f "$OUT/.seed.json" "$OUT/.sources.json"
echo "evidence in $OUT (raw command output: $EV)"
