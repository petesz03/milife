#!/usr/bin/env bash
set -euo pipefail

# Resource-Budget & Health Verification Script for 4-Core / 8 GB RAM / 200 GB SSD Host
# Usage:
#   MILIFE_URL="http://127.0.0.1:8443" MILIFE_TOKEN="<token>" ./scripts/soak-check.sh

MILIFE_URL="${MILIFE_URL:-http://127.0.0.1:8443}"
MILIFE_TOKEN="${MILIFE_TOKEN:-}"

auth_header=()
if [[ -n "$MILIFE_TOKEN" ]]; then
  auth_header=(-H "Authorization: Bearer ${MILIFE_TOKEN}")
fi

echo "==> Checking /api/v1/health..."
curl -fsS "${auth_header[@]}" "${MILIFE_URL}/api/v1/health" | jq .

echo "==> Checking /api/v1/storage/stats (200 GB SSD & 15 GiB preview cache budget)..."
curl -fsS "${auth_header[@]}" "${MILIFE_URL}/api/v1/storage/stats" | jq .

echo "==> Checking /api/v1/security/status (PQ crypto, strict auth, host binaries, provider audits)..."
curl -fsS "${auth_header[@]}" "${MILIFE_URL}/api/v1/security/status" | jq '{pq: .pq_key_encapsulation, vault_mode: .vault_mode, strict_auth: .strict_device_auth, active_devices: .active_devices, provider_findings: (.provider_security_findings | length), host_binaries: .host_binaries}'

echo "==> Checking host memory & disk headroom..."
free -h || true
df -h /var/lib/milife 2>/dev/null || df -h .
