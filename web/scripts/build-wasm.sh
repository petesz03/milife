#!/usr/bin/env bash
set -euo pipefail

# Builds the pure-Rust Hybrid PQ crypto crate (`milife-crypto-wasm`) into `web/public/wasm/`
# so the desktop web app executes ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 + XChaCha20-Poly1305
# directly in WebAssembly.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/web/public/wasm"

mkdir -p "${OUT_DIR}"
wasm-pack build "${ROOT_DIR}/crates/milife-crypto-wasm" \
  --target web \
  --release \
  --out-dir "${OUT_DIR}"

echo "Built milife-crypto-wasm into ${OUT_DIR}"
