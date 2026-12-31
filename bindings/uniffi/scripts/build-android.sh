#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
API_LEVEL="${API_LEVEL:-24}"
ABIS="${ABIS:-arm64-v8a x86_64}"

ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK_ROOT="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1)}}"
if [ -z "${NDK_ROOT}" ] || [ ! -d "${NDK_ROOT}" ]; then
  echo "Android NDK not found under ${ANDROID_HOME}/ndk" >&2
  exit 1
fi

HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
TOOLCHAIN="${NDK_ROOT}/toolchains/llvm/prebuilt/${HOST_OS}-x86_64"
JNI_OUT="${ROOT_DIR}/android/src/main/jniLibs"
KT_OUT="${ROOT_DIR}/android/src/main/kotlin"
mkdir -p "${JNI_OUT}" "${KT_OUT}"

FIRST_SO=""
for ABI in ${ABIS}; do
  case "${ABI}" in
    arm64-v8a) TARGET="aarch64-linux-android" ;;
    x86_64)    TARGET="x86_64-linux-android" ;;
    *)
      echo "Unsupported ABI: ${ABI} (expected arm64-v8a or x86_64)" >&2
      exit 1
      ;;
  esac
  CC_BIN="${TOOLCHAIN}/bin/${TARGET}${API_LEVEL}-clang"
  TARGET_UPPER="$(echo "${TARGET}" | tr '[:lower:]-' '[:upper:]_')"
  TARGET_LOWER="$(echo "${TARGET}" | tr '-' '_')"

  echo "==> Building libunkernel_uniffi.so for ${ABI} (${TARGET}, API ${API_LEVEL}, 16 KiB aligned)"
  (
    cd "${ROOT_DIR}"
    env \
      ANDROID_API_LEVEL="${API_LEVEL}" \
      "CARGO_TARGET_${TARGET_UPPER}_LINKER=${CC_BIN}" \
      "CARGO_TARGET_${TARGET_UPPER}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
      "CC_${TARGET_LOWER}=${CC_BIN}" \
      "AR_${TARGET_LOWER}=${TOOLCHAIN}/bin/llvm-ar" \
      "RANLIB_${TARGET_LOWER}=${TOOLCHAIN}/bin/llvm-ranlib" \
      cargo build --release --locked --lib --target "${TARGET}"
  )

  mkdir -p "${JNI_OUT}/${ABI}"
  SO_SRC="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}/${TARGET}/release/libunkernel_uniffi.so"
  cp "${SO_SRC}" "${JNI_OUT}/${ABI}/libunkernel_uniffi.so"
  [ -z "${FIRST_SO}" ] && FIRST_SO="${JNI_OUT}/${ABI}/libunkernel_uniffi.so"
done

echo "==> Generating Kotlin bindings into ${KT_OUT}"
(
  cd "${ROOT_DIR}"
  cargo run --locked --bin uniffi-bindgen -- generate \
    --library "${FIRST_SO}" \
    --language kotlin \
    --out-dir "${KT_OUT}"
)

# Strip symbols after uniffi-bindgen reads UNIFFI_META_* metadata to keep AAR size minimal.
if [ -x "${TOOLCHAIN}/bin/llvm-strip" ]; then
  for ABI in ${ABIS}; do
    "${TOOLCHAIN}/bin/llvm-strip" --strip-unneeded "${JNI_OUT}/${ABI}/libunkernel_uniffi.so"
  done
fi

echo "==> Android UniFFI module ready:"
find "${JNI_OUT}" "${KT_OUT}" -type f | sort
