#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${TARGET:-aarch64-apple-darwin}"
SWIFT_OUT="${ROOT_DIR}/swift/Sources/Unkernel"
HEADERS_OUT="${ROOT_DIR}/generated/swift-headers"
mkdir -p "${SWIFT_OUT}" "${HEADERS_OUT}"

echo "==> Building libunkernel_uniffi (${TARGET})"
(
  cd "${ROOT_DIR}"
  cargo build --release --locked --lib --target "${TARGET}"
)

LIB_EXT="dylib"
[ "$(uname -s)" = "Linux" ] && LIB_EXT="so"
LIB_PATH="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}/${TARGET}/release/libunkernel_uniffi.${LIB_EXT}"
[ -f "${LIB_PATH}" ] || LIB_PATH="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}/${TARGET}/release/libunkernel_uniffi.a"

echo "==> Generating Swift bindings into ${SWIFT_OUT}"
(
  cd "${ROOT_DIR}"
  cargo run --locked --bin uniffi-bindgen -- generate \
    --library "${LIB_PATH}" \
    --language swift \
    --out-dir "${HEADERS_OUT}"
)

cp "${HEADERS_OUT}"/*.swift "${SWIFT_OUT}/"
echo "==> Swift bindings ready in ${SWIFT_OUT} (headers + modulemap in ${HEADERS_OUT})"
ls -lh "${SWIFT_OUT}" "${HEADERS_OUT}"
