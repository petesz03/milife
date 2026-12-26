#!/usr/bin/env bash
set -euo pipefail

# Automated MiLife Backup Verify & Bare-Metal Restore Drill Script
# Usage:
#   MILIFE_URL="https://milife-hub.tailnet.ts.net" \
#   MILIFE_TOKEN="<device-bearer-token>" \
#   ./scripts/restore-drill.sh

MILIFE_URL="${MILIFE_URL:-http://127.0.0.1:8443}"
MILIFE_TOKEN="${MILIFE_TOKEN:-}"

auth_header=()
if [[ -n "$MILIFE_TOKEN" ]]; then
  auth_header=(-H "Authorization: Bearer ${MILIFE_TOKEN}")
fi

echo "==> [1/3] Triggering atomic PQ-encrypted backup snapshot..."
curl -fsS -X POST "${auth_header[@]}" "${MILIFE_URL}/api/v1/backups/run" | jq '{run_id: .run.run_id, status: .run.status, blobs: .run.blob_count, sqlite_bytes: .run.sqlite_bytes}'

echo "==> [2/3] Verifying BLAKE3 snapshot manifest checksums..."
curl -fsS -X POST "${auth_header[@]}" "${MILIFE_URL}/api/v1/backups/verify" | jq '{status: .run.status, integrity_check: .integrity_check}'

echo "==> [3/3] Executing bare-metal restore drill (PQ decrypt + PRAGMA integrity_check + record decryption)..."
curl -fsS -X POST "${auth_header[@]}" "${MILIFE_URL}/api/v1/backups/restore-drill" | jq '{status: .run.status, integrity_check: .integrity_check, records_verified: .run.records_verified, detail: .run.detail}'

echo "==> Restore drill completed successfully."
