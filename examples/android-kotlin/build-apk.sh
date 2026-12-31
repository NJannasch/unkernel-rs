#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
UNIFFI_DIR="$(cd "${ROOT_DIR}/../../bindings/uniffi" && pwd)"
ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
export ANDROID_HOME

# 1. Build UniFFI native libraries & generated Kotlin if missing
if [ ! -f "${UNIFFI_DIR}/android/src/main/jniLibs/arm64-v8a/libunkernel_uniffi.so" ] || \
   [ ! -f "${UNIFFI_DIR}/android/src/main/kotlin/dev/unkernel/uniffi/unkernel_uniffi.kt" ]; then
  echo "==> Building UniFFI Android bindings first..."
  (cd "${UNIFFI_DIR}" && ./scripts/build-android.sh)
fi

# 2. Locate Gradle (prefer system gradle, fallback to cached Gradle 9.1.0 wrapper dist)
GRADLE_BIN="${GRADLE_BIN:-$(command -v gradle || ls -d "$HOME"/.gradle/wrapper/dists/gradle-*/**/gradle-*/bin/gradle 2>/dev/null | sort -V | tail -n 1 || true)}"
if [ -z "${GRADLE_BIN}" ] || [ ! -x "${GRADLE_BIN}" ]; then
  echo "Gradle not found. Open examples/android-kotlin/ in Android Studio or install Gradle 9.1+." >&2
  exit 1
fi

echo "==> Building Unkernel Pocket APK with ${GRADLE_BIN}"
(cd "${ROOT_DIR}" && "${GRADLE_BIN}" :app:assembleDebug)

APK_PATH="${ROOT_DIR}/app/build/outputs/apk/debug/app-debug.apk"
echo "==> APK built: ${APK_PATH} ($(du -h "${APK_PATH}" | cut -f1))"

BT_DIR="$(ls -d "${ANDROID_HOME}"/build-tools/* 2>/dev/null | sort -V | tail -n 1 || true)"
if [ -n "${BT_DIR}" ] && [ -x "${BT_DIR}/zipalign" ]; then
  echo "==> Verifying 16 KiB APK alignment..."
  "${BT_DIR}/zipalign" -c -P 16 4 "${APK_PATH}" && echo "✔ 16 KiB alignment verified"
fi
