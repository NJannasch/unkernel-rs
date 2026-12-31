#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
ABI="${ABI:-arm64-v8a}"
API_LEVEL="${API_LEVEL:-24}"
INSTALL="${INSTALL:-1}"

case "${ABI}" in
  arm64-v8a) TARGET="aarch64-linux-android" ;;
  x86_64)    TARGET="x86_64-linux-android" ;;
  *)
    echo "Unsupported ABI: ${ABI} (expected arm64-v8a or x86_64)" >&2
    exit 1
    ;;
esac

ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK_ROOT="${ANDROID_NDK_HOME:-$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1)}"
BT_DIR="$(ls -d "${ANDROID_HOME}"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"
PLATFORM_JAR="$(ls -d "${ANDROID_HOME}"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)"

if [ -z "${NDK_ROOT}" ] || [ ! -d "${NDK_ROOT}" ]; then
  echo "Android NDK not found under ${ANDROID_HOME}/ndk" >&2
  exit 1
fi

HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_TAG="${HOST_OS}-x86_64"
TOOLCHAIN="${NDK_ROOT}/toolchains/llvm/prebuilt/${HOST_TAG}"
CC_BIN="${TOOLCHAIN}/bin/${TARGET}${API_LEVEL}-clang"
TARGET_UPPER="$(echo "${TARGET}" | tr '[:lower:]-' '[:upper:]_')"
TARGET_LOWER="$(echo "${TARGET}" | tr '-' '_')"

echo "==> Building libunkernel_demo.so (${TARGET}, API ${API_LEVEL}, 16 KiB aligned)"
(
  cd "${ROOT_DIR}/rust"
  env \
    ANDROID_API_LEVEL="${API_LEVEL}" \
    "CARGO_TARGET_${TARGET_UPPER}_LINKER=${CC_BIN}" \
    "CARGO_TARGET_${TARGET_UPPER}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
    "CC_${TARGET_LOWER}=${CC_BIN}" \
    "AR_${TARGET_LOWER}=${TOOLCHAIN}/bin/llvm-ar" \
    "RANLIB_${TARGET_LOWER}=${TOOLCHAIN}/bin/llvm-ranlib" \
    cargo build --release --target "${TARGET}"
)

BUILD_DIR="${ROOT_DIR}/build/${ABI}"
DIST_DIR="${ROOT_DIR}/dist"
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/classes" "${BUILD_DIR}/dex" "${BUILD_DIR}/apk/lib/${ABI}" "${DIST_DIR}"

cp "${ROOT_DIR}/rust/target/${TARGET}/release/libunkernel_demo.so" "${BUILD_DIR}/apk/lib/${ABI}/libunkernel_demo.so"

echo "==> Compiling MainActivity.java & packaging 16 KiB-aligned APK"
javac -source 11 -target 11 -cp "${PLATFORM_JAR}" -d "${BUILD_DIR}/classes" \
  "${ROOT_DIR}/app/src/dev/unkernel/demo/MainActivity.java"
"${BT_DIR}/d8" --min-api "${API_LEVEL}" --lib "${PLATFORM_JAR}" --output "${BUILD_DIR}/dex" \
  $(find "${BUILD_DIR}/classes" -name '*.class')
"${BT_DIR}/aapt2" link -I "${PLATFORM_JAR}" \
  --manifest "${ROOT_DIR}/app/AndroidManifest.xml" \
  -o "${BUILD_DIR}/unsigned.apk"

cp "${BUILD_DIR}/dex/classes.dex" "${BUILD_DIR}/apk/classes.dex"
(cd "${BUILD_DIR}/apk" && zip -q -0 "${BUILD_DIR}/unsigned.apk" classes.dex "lib/${ABI}/libunkernel_demo.so")
"${BT_DIR}/zipalign" -f -P 16 4 "${BUILD_DIR}/unsigned.apk" "${BUILD_DIR}/aligned.apk"

KEYSTORE="${BUILD_DIR}/debug.jks"
keytool -genkeypair -keystore "${KEYSTORE}" -storepass android -keypass android \
  -alias debug -keyalg RSA -keysize 2048 -validity 365 \
  -dname "CN=UnkernelDemo,O=Unkernel,C=US" >/dev/null 2>&1

OUT_APK="${DIST_DIR}/unkernel-demo-${ABI}.apk"
"${BT_DIR}/apksigner" sign --ks "${KEYSTORE}" --ks-pass pass:android --key-pass pass:android \
  --out "${OUT_APK}" "${BUILD_DIR}/aligned.apk"
"${BT_DIR}/apksigner" verify "${OUT_APK}"
echo "==> Built ${OUT_APK}"

if [ "${INSTALL}" = "1" ]; then
  echo "==> Installing and launching on connected Android device/emulator"
  "${ANDROID_HOME}/platform-tools/adb" install -r "${OUT_APK}"
  "${ANDROID_HOME}/platform-tools/adb" shell am start -W -n dev.unkernel.demo/.MainActivity
  echo "==> Watch output with: adb logcat -s UnkernelDemo:I"
fi
