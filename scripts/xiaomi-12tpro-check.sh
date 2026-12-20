#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only device check by default. Install only when an APK path is supplied.
# Usage: ANDROID_SERIAL=... sh scripts/xiaomi-12tpro-check.sh [path/to/idroid.apk | --logs NEW_DIRECTORY]
set -eu
if [ "${1:-}" = "--logs" ]; then
  [ "$#" -eq 2 ] || { echo "Usage: $0 --logs NEW_DIRECTORY" >&2; exit 2; }
  command -v adb >/dev/null || { echo "adb is required" >&2; exit 1; }
  adb get-state >/dev/null
  umask 077
  mkdir "$2"
  for log in ikernel.log gpu-host.log; do
    if adb exec-out run-as dev.idroid.panel cat "files/$log" > "$2/$log.tmp" 2>/dev/null; then
      mv "$2/$log.tmp" "$2/$log"
      echo "Saved $2/$log"
    else
      rm -f "$2/$log.tmp"
      echo "Unavailable: $log" >&2
    fi
  done
  echo "Review logs for private data before sharing."
  exit 0
fi
if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [apk]" >&2
  exit 2
fi
command -v adb >/dev/null || { echo "adb is required" >&2; exit 1; }
adb get-state >/dev/null
prop() { adb shell getprop "$1" | tr -d '\r'; }
device=$(prop ro.product.device)
echo "Model: $(prop ro.product.model)"
echo "Device: $device"
echo "Android SDK: $(prop ro.build.version.sdk)"
echo "ABI: $(prop ro.product.cpu.abi)"
echo "Kernel: $(adb shell uname -r | tr -d '\r')"
adb shell 'grep -E "^(MemTotal|MemAvailable):" /proc/meminfo; df -h /data'
if adb shell 'cat /proc/cpuinfo' | grep -qw atomics; then
  echo "LSE atomics: reported"
else
  echo "LSE atomics: not reported; check the app's device guide"
fi
echo "GPU compatibility must be checked in the app's Graphics setup step."
if [ "$#" -eq 1 ]; then
  case "$device" in
    diting) ;;
    *) echo "Expected Xiaomi 12T Pro (diting); refusing installation on $device" >&2; exit 1 ;;
  esac
  [ -f "$1" ] || { echo "APK not found: $1" >&2; exit 1; }
  adb install -r "$1"
  echo "APK installed. Open the app and complete the firmware setup."
fi
