#!/usr/bin/env bash
set -euo pipefail

# Builds `milife-client-core` shared libraries for Android ABIs via cargo-ndk.
# Prerequisites:
#   rustup target add aarch64-linux-android x86_64-linux-android
#   cargo install cargo-ndk

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
JNI_OUT="${ROOT_DIR}/android/app/src/main/jniLibs"

mkdir -p "${JNI_OUT}"
cd "${ROOT_DIR}"

cargo ndk \
  -t arm64-v8a \
  -t x86_64 \
  -o "${JNI_OUT}" \
  build -p milife-client-core --release

echo "Built Android JNI libraries into ${JNI_OUT}"
