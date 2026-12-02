#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <fp-capture-bin> <out-dir> [targets-csv: firefox-android,chrome-android]" >&2
  exit 2
fi

FP_CAPTURE="$1"
OUT_DIR="$2"
TARGETS_CSV="${3:-firefox-android,chrome-android}"

SNI_HOST="fp-capture.10.0.2.2.sslip.io"
SAMPLES=5
WORK_DIR="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

should_run() {
  local t="$1"
  if [[ "$TARGETS_CSV" == "all" || ",$TARGETS_CSV," == *",$t,"* ]]; then
    return 0
  fi
  return 1
}

wait_for_port() {
  local ready_file="$1"
  local port=""
  for _ in $(seq 1 150); do
    if [[ -s "$ready_file" ]]; then
      local addr
      addr="$(tr -d '[:space:]' < "$ready_file")"
      port="${addr##*:}"
      if [[ -n "$port" ]]; then
        echo "$port"
        return 0
      fi
    fi
    sleep 0.1
  done
  return 1
}

# Verify sslip.io resolves to 10.0.2.2 from the host before starting captures.
RESOLVED_IP="$(python3 - <<PY
import socket, sys
try:
    print(socket.gethostbyname("${SNI_HOST}"))
except Exception as e:
    sys.stderr.write(f"DNS lookup failed for ${SNI_HOST}: {e}\n")
    sys.exit(1)
PY
)"
if [[ "$RESOLVED_IP" != "10.0.2.2" ]]; then
  echo "Expected ${SNI_HOST} to resolve to 10.0.2.2, got ${RESOLVED_IP}" >&2
  exit 1
fi
echo "[android] Verified ${SNI_HOST} -> ${RESOLVED_IP}"

adb wait-for-device

capture_firefox_android() {
  local target="firefox-android"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local apk_url
  apk_url="$(python3 - <<'PY'
import re, sys, urllib.parse, urllib.request

base = "https://archive.mozilla.org/pub/fenix/releases/"
html = urllib.request.urlopen(base, timeout=20).read().decode("utf-8", "ignore")
versions = re.findall(r'href="(?:/pub/fenix/releases/)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/"', html)
if not versions:
    sys.stderr.write("No stable Fenix versions found\n")
    sys.exit(1)

def ver_key(v):
    return tuple(int(x) for x in v.split("."))

versions = sorted(set(versions), key=ver_key, reverse=True)
for ver in versions[:5]:
    arch_dir = f"{base}{ver}/android/fenix-{ver}-android-x86_64/"
    try:
        sub_html = urllib.request.urlopen(arch_dir, timeout=20).read().decode("utf-8", "ignore")
    except Exception:
        continue
    apks = re.findall(r'href="([^"]*x86_64\.apk)"', sub_html)
    if apks:
        print(urllib.parse.urljoin(arch_dir, apks[0]))
        sys.exit(0)

sys.stderr.write("Could not locate an x86_64 Fenix APK\n")
sys.exit(1)
PY
)" || return 1
  echo "[$target] Downloading Fenix APK: $apk_url"
  local apk_path="$WORK_DIR/fenix-x86_64.apk"
  curl -fsSL -o "$apk_path" "$apk_url" || return 1
  adb install -r -g "$apk_path" || return 1

  local fx_ver
  fx_ver="$(adb shell dumpsys package org.mozilla.firefox | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  echo "[$target] Installed org.mozilla.firefox version=$fx_ver"

  local ready_file="$WORK_DIR/fx.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "firefox-android" \
    -browser-version "${fx_ver:-unknown}" \
    -os "android" \
    -arch "x86_64" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 150s \
    -artifact-dir "$target_out" &
  SERVER_PID=$!

  local port
  port="$(wait_for_port "$ready_file")" || {
    echo "[$target] fp-capture server failed to become ready" >&2
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    return 1
  }

  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} via IntentReceiverActivity"
    adb shell am start -W -a android.intent.action.VIEW \
      -n org.mozilla.firefox/org.mozilla.fenix.IntentReceiverActivity \
      -d "https://${SNI_HOST}:${port}/sample-${i}" || \
      adb shell am start -W -a android.intent.action.VIEW -d "https://${SNI_HOST}:${port}/sample-${i}" org.mozilla.firefox || true
    local wait_secs=6
    if [[ "$i" -eq 1 ]]; then
      wait_secs=15
    fi
    for _ in $(seq 1 "$wait_secs"); do
      if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        break
      fi
      sleep 1
    done
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    echo "[$target] Recent emulator logcat (GeckoConsole/Fenix/ActivityTaskManager):" >&2
    adb logcat -d -s GeckoConsole:* Fenix:* ActivityTaskManager:* 2>/dev/null | tail -n 25 >&2 || true
    adb shell am force-stop org.mozilla.firefox || true
    return $rc
  fi
  adb shell am force-stop org.mozilla.firefox || true
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

capture_chrome_android() {
  local target="chrome-android"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  if ! adb shell pm path com.android.chrome >/dev/null 2>&1; then
    echo "[$target] com.android.chrome is not installed on emulator image" >&2
    return 1
  fi

  local chrome_ver
  chrome_ver="$(adb shell dumpsys package com.android.chrome | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  echo "[$target] Found com.android.chrome version=$chrome_ver"

  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check" > /data/local/tmp/chrome-command-line'
  adb shell am set-debug-app --persistent com.android.chrome || true

  local ready_file="$WORK_DIR/chrome.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "chrome-android" \
    -browser-version "${chrome_ver:-unknown}" \
    -os "android" \
    -arch "x86_64" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 150s \
    -artifact-dir "$target_out" &
  SERVER_PID=$!

  local port
  port="$(wait_for_port "$ready_file")" || {
    echo "[$target] fp-capture server failed to become ready" >&2
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    return 1
  }

  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    adb shell am force-stop com.android.chrome || true
    adb shell am start -a android.intent.action.VIEW \
      -n com.android.chrome/com.google.android.apps.chrome.Main \
      -d "https://${SNI_HOST}:${port}/sample-${i}" >/dev/null 2>&1 || true
    sleep 5
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  adb shell am force-stop com.android.chrome || true
  if [[ $rc -ne 0 ]]; then
    return $rc
  fi
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

OVERALL_RC=0
if should_run "firefox-android"; then
  if ! capture_firefox_android; then
    echo "[firefox-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "chrome-android"; then
  if ! capture_chrome_android; then
    echo "[chrome-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

exit "$OVERALL_RC"
