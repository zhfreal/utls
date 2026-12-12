#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <fp-capture-bin> <out-dir> [targets-csv: firefox-android,chrome-android,edge-android,opera-android]" >&2
  exit 2
fi

FP_CAPTURE="$1"
OUT_DIR="$2"
TARGETS_CSV="${3:-firefox-android,chrome-android,edge-android,opera-android}"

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

detect_pkg_arch() {
  local pkg="$1"
  local abi
  abi="$(adb shell dumpsys package "$pkg" 2>/dev/null | awk -F= '/primaryCpuAbi=/{print $2; exit}' | tr -d '\r[:space:]')"
  case "$abi" in
    arm64-v8a) echo "arm64" ;;
    armeabi-v7a|armeabi) echo "arm" ;;
    x86_64) echo "x86_64" ;;
    x86) echo "x86" ;;
    *) echo "x86_64" ;;
  esac
}

dump_android_debug() {
  local target="$1"
  local pkg="$2"
  echo "[$target] Package info ($pkg):" >&2
  adb shell dumpsys package "$pkg" 2>/dev/null | grep -E 'versionName=|primaryCpuAbi=' | head -n 6 >&2 || true
  echo "[$target] Focused window:" >&2
  adb shell dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 10 >&2 || true
  echo "[$target] UI hierarchy snippet:" >&2
  adb shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1 || true
  adb shell cat /data/local/tmp/ui.xml 2>/dev/null | head -c 3000 >&2 || true
  echo "" >&2
  echo "[$target] Filtered crash/activity logcat:" >&2
  adb logcat -d -v time AndroidRuntime:E libc:F DEBUG:F ActivityTaskManager:I *:S 2>/dev/null | tail -n 50 >&2 || true
  echo "[$target] Recent logcat:" >&2
  adb logcat -d 2>/dev/null | tail -n 30 >&2 || true
}

wait_with_server_poll() {
  local wait_secs="$1"
  for _ in $(seq 1 "$wait_secs"); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    sleep 1
  done
}

resolve_view_activity() {
  local pkg="$1"
  local resolved
  resolved="$(adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -d "https://example.com" "$pkg" 2>/dev/null | tail -n 1 | tr -d '\r[:space:]')"
  if [[ "$resolved" == "$pkg/"* ]]; then
    echo "$resolved"
    return 0
  fi
  return 1
}

resolve_aptoide_apk() {
  local pkg="$1"
  local emu_abis="$2"
  python3 - "$pkg" "$emu_abis" <<'PY'
import json, struct, sys, urllib.request

pkg = sys.argv[1]
emu_abis = [a.strip() for a in sys.argv[2].split(",") if a.strip()]
headers = {"User-Agent": "Mozilla/5.0"}

def fetch_json(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())

def peek_zip_abis(url):
    req = urllib.request.Request(url, method="HEAD", headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        size = int(r.headers["Content-Length"])
        final = r.url
    tail_len = min(size, 524288)
    tail_start = size - tail_len
    tail = urllib.request.urlopen(
        urllib.request.Request(final, headers={**headers, "Range": f"bytes={tail_start}-{size - 1}"}),
        timeout=25,
    ).read()
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        return None
    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd + 12)
    if cd_offset >= tail_start:
        cd = tail[cd_offset - tail_start : cd_offset - tail_start + cd_size]
    else:
        cd = urllib.request.urlopen(
            urllib.request.Request(final, headers={**headers, "Range": f"bytes={cd_offset}-{cd_offset + cd_size - 1}"}),
            timeout=25,
        ).read()
    pos = 0
    abis = set()
    while pos + 46 <= len(cd) and cd[pos : pos + 4] == b"PK\x01\x02":
        nlen, xlen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        fname = cd[pos + 46 : pos + 46 + nlen].decode("utf-8", "replace")
        if fname.startswith("lib/") and len(fname.split("/")) > 2:
            abis.add(fname.split("/")[1])
        pos += 46 + nlen + xlen + clen
    return sorted(abis)

versions_url = f"https://ws75.aptoide.com/api/7/listAppVersions/package_name={pkg}/limit=12"
versions_data = fetch_json(versions_url)
candidates = versions_data.get("list", [])
if not candidates:
    meta_data = fetch_json(f"https://ws75.aptoide.com/api/7/app/get/package_name={pkg}/aab=1")
    node = meta_data.get("nodes", {}).get("meta", {}).get("data", {})
    if node:
        candidates = [node]

for item in candidates:
    app_id = item.get("id")
    if app_id:
        meta_data = fetch_json(f"https://ws75.aptoide.com/api/7/app/get/app_id={app_id}/aab=1")
        node = meta_data.get("nodes", {}).get("meta", {}).get("data", {})
    else:
        node = item
    f = node.get("file", {})
    path = f.get("path") or ""
    ver = f.get("vername") or ""
    filesize = int(f.get("filesize") or 0)
    if not path or filesize < 50_000_000:
        sys.stderr.write(f"[aptoide] skip {pkg} ver={ver} size={filesize} (stub or missing path)\n")
        continue
    try:
        abis = peek_zip_abis(path)
    except Exception as e:
        sys.stderr.write(f"[aptoide] peek error for {pkg} ver={ver}: {e}\n")
        continue
    splits = [s.get("path") for s in (node.get("aab") or {}).get("splits", []) if s.get("path")]
    sys.stderr.write(f"[aptoide] candidate {pkg} ver={ver} size={filesize} abis={abis} splits={len(splits)}\n")
    if abis is None:
        continue
    if len(abis) == 0 or any(a in emu_abis for a in abis):
        print(f"{ver}|{path}|{','.join(splits)}")
        sys.exit(0)

sys.stderr.write(f"[aptoide] no compatible standalone APK found for {pkg} on {emu_abis}\n")
sys.exit(1)
PY
}

install_aptoide_apks() {
  local target="$1"
  local pkg="$2"
  local resolved="$3"

  local resolved_ver="${resolved%%|*}"
  local rest="${resolved#*|}"
  local base_url="${rest%%|*}"
  local splits_csv="${rest#*|}"

  local apk_dir="$WORK_DIR/${target}-apks"
  mkdir -p "$apk_dir"

  echo "[$target] Downloading base APK ($pkg $resolved_ver): $base_url"
  curl -fsSL -A "Mozilla/5.0" -o "$apk_dir/base.apk" "$base_url" || return 1

  local apks=("$apk_dir/base.apk")
  if [[ -n "$splits_csv" ]]; then
    local idx=0
    local IFS=','
    read -ra split_urls <<< "$splits_csv"
    for su in "${split_urls[@]}"; do
      if [[ -n "$su" ]]; then
        idx=$((idx + 1))
        echo "[$target] Downloading split APK #${idx}: $su"
        curl -fsSL -A "Mozilla/5.0" -o "$apk_dir/split-${idx}.apk" "$su" || return 1
        apks+=("$apk_dir/split-${idx}.apk")
      fi
    done
  fi

  if [[ ${#apks[@]} -gt 1 ]]; then
    echo "[$target] Installing ${#apks[@]} APKs via adb install-multiple..."
    if ! adb install-multiple -r -g "${apks[@]}" 2>&1; then
      echo "[$target] install-multiple failed, retrying with -d..." >&2
      adb install-multiple -r -d -g "${apks[@]}" || return 1
    fi
  else
    echo "[$target] Installing standalone APK via adb install..."
    if ! adb install -r -g "${apks[0]}" 2>&1; then
      echo "[$target] adb install failed, retrying with -d..." >&2
      adb install -r -d -g "${apks[0]}" || return 1
    fi
  fi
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
EMULATOR_ABIS="$(adb shell getprop ro.product.cpu.abilist | tr -d '\r[:space:]')"
echo "[android] Emulator ABI list: ${EMULATOR_ABIS}"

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
    -arch "$(detect_pkg_arch org.mozilla.firefox)" \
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
    wait_with_server_poll "$wait_secs"
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    echo "[$target] Recent emulator logcat (GeckoConsole/Fenix/ActivityTaskManager):" >&2
    adb logcat -d -s GeckoConsole:* Fenix:* ActivityTaskManager:* 2>/dev/null | tail -n 25 >&2 || true
    dump_android_debug "$target" "org.mozilla.firefox"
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

  local resolved
  resolved="$(resolve_aptoide_apk com.android.chrome "$EMULATOR_ABIS")" || return 1
  install_aptoide_apks "$target" "com.android.chrome" "$resolved" || return 1

  if ! adb shell pm path com.android.chrome >/dev/null 2>&1; then
    echo "[$target] com.android.chrome is not installed on emulator image" >&2
    return 1
  fi

  local chrome_ver
  chrome_ver="$(adb shell dumpsys package com.android.chrome | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local chrome_arch
  chrome_arch="$(detect_pkg_arch com.android.chrome)"
  echo "[$target] Installed com.android.chrome version=$chrome_ver arch=$chrome_arch"

  local chrome_major="${chrome_ver%%.*}"
  if [[ "$chrome_major" == "124" || -z "$chrome_major" ]]; then
    echo "[$target] Chrome upgrade failed; version is still $chrome_ver" >&2
    dump_android_debug "$target" "com.android.chrome"
    return 1
  fi

  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check" > /data/local/tmp/chrome-command-line'
  adb shell am set-debug-app --persistent com.android.chrome || true

  local ready_file="$WORK_DIR/chrome.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "chrome-android" \
    -browser-version "${chrome_ver:-unknown}" \
    -os "android" \
    -arch "$chrome_arch" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 240s \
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

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Chrome"
    adb shell am start -W -a android.intent.action.VIEW \
      -n com.android.chrome/com.google.android.apps.chrome.Main \
      -d "https://${SNI_HOST}:${port}/sample-${i}" || \
      adb shell am start -W -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.android.chrome || true
    local wait_secs=8
    if [[ "$i" -eq 1 ]]; then
      wait_secs=25
    fi
    wait_with_server_poll "$wait_secs"
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "com.android.chrome"
    adb shell am force-stop com.android.chrome || true
    return $rc
  fi
  adb shell am force-stop com.android.chrome || true
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

capture_edge_android() {
  local target="edge-android"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local resolved
  resolved="$(resolve_aptoide_apk com.microsoft.emmx "$EMULATOR_ABIS")" || return 1
  install_aptoide_apks "$target" "com.microsoft.emmx" "$resolved" || return 1

  local edge_ver
  edge_ver="$(adb shell dumpsys package com.microsoft.emmx | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local edge_arch
  edge_arch="$(detect_pkg_arch com.microsoft.emmx)"
  echo "[$target] Installed com.microsoft.emmx version=$edge_ver arch=$edge_arch"

  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check" > /data/local/tmp/chrome-command-line'
  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check" > /data/local/tmp/edge-command-line'
  adb shell am set-debug-app --persistent com.microsoft.emmx || true

  local view_component=""
  view_component="$(resolve_view_activity com.microsoft.emmx || true)"
  echo "[$target] Resolved VIEW activity: ${view_component:-<package intent>}"

  local ready_file="$WORK_DIR/edge.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "edge-android" \
    -browser-version "${edge_ver:-unknown}" \
    -os "android" \
    -arch "$edge_arch" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 240s \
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

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Edge"
    if [[ -n "$view_component" ]]; then
      adb shell am start -W -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        adb shell am start -W -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.microsoft.emmx || true
    else
      adb shell am start -W -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.microsoft.emmx || true
    fi
    local wait_secs=8
    if [[ "$i" -eq 1 ]]; then
      wait_secs=25
    fi
    wait_with_server_poll "$wait_secs"
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "com.microsoft.emmx"
    adb shell am force-stop com.microsoft.emmx || true
    return $rc
  fi
  adb shell am force-stop com.microsoft.emmx || true
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

capture_opera_android() {
  local target="opera-android"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local apk_url
  apk_url="$(python3 - "$EMULATOR_ABIS" <<'PY'
import re, sys, urllib.parse, urllib.request

emu_abis = [a.strip() for a in sys.argv[1].split(",") if a.strip()]
base = "https://ftp.opera.com/pub/opera/android/"
html = urllib.request.urlopen(base, timeout=20).read().decode("utf-8", "ignore")
dirs = re.findall(r'href="([0-9][^"]+)/"', html)
if not dirs:
    sys.stderr.write("No Opera Android release directories found\n")
    sys.exit(1)

def num_key(s):
    return [int(x) for x in re.findall(r"\d+", s)]

# Match emulator ABI list in priority order (arm64-v8a -> arm8, x86 -> x86, armeabi-v7a -> arm7)
abi_suffixes = []
if "arm64-v8a" in emu_abis:
    abi_suffixes.append("_Generic_Opera_arm8_LZMA.apk")
if "x86" in emu_abis:
    abi_suffixes.append("_Generic_Opera_x86_LZMA.apk")
if "armeabi-v7a" in emu_abis or "armeabi" in emu_abis:
    abi_suffixes.append("_Generic_Opera_arm7_LZMA.apk")
if not abi_suffixes:
    abi_suffixes = ["_Generic_Opera_arm8_LZMA.apk", "_Generic_Opera_x86_LZMA.apk"]

dirs = sorted(set(dirs), key=num_key, reverse=True)
for d in dirs[:5]:
    sub_url = urllib.parse.urljoin(base, d + "/")
    try:
        sub_html = urllib.request.urlopen(sub_url, timeout=20).read().decode("utf-8", "ignore")
    except Exception:
        continue
    for suffix in abi_suffixes:
        apks = sorted(set(re.findall(rf'href="([^"]*{re.escape(suffix)})"', sub_html)))
        if apks:
            print(urllib.parse.urljoin(sub_url, apks[-1]))
            sys.exit(0)

sys.stderr.write(f"Could not locate an Opera Android APK matching {emu_abis}\n")
sys.exit(1)
PY
)" || return 1

  echo "[$target] Downloading Opera Android APK: $apk_url"
  local opera_apk="$WORK_DIR/opera.apk"
  curl -fsSL -o "$opera_apk" "$apk_url" || return 1
  adb install -r -g "$opera_apk" || return 1

  local opera_ver
  opera_ver="$(adb shell dumpsys package com.opera.browser | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local opera_arch
  opera_arch="$(detect_pkg_arch com.opera.browser)"
  echo "[$target] Installed com.opera.browser version=$opera_ver arch=$opera_arch"

  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check" > /data/local/tmp/chrome-command-line'

  local view_component=""
  view_component="$(resolve_view_activity com.opera.browser || true)"
  echo "[$target] Resolved VIEW activity: ${view_component:-<package intent>}"

  local ready_file="$WORK_DIR/opera.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "opera-android" \
    -browser-version "${opera_ver:-unknown}" \
    -os "android" \
    -arch "$opera_arch" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 240s \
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

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Opera"
    if [[ -n "$view_component" ]]; then
      adb shell am start -W -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        adb shell am start -W -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.opera.browser || true
    else
      adb shell am start -W -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.opera.browser || \
        adb shell am start -W -a android.intent.action.VIEW \
          -n com.opera.browser/com.opera.Opera \
          -d "https://${SNI_HOST}:${port}/sample-${i}" || true
    fi
    local wait_secs=8
    if [[ "$i" -eq 1 ]]; then
      wait_secs=25
    fi
    wait_with_server_poll "$wait_secs"
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "com.opera.browser"
    adb shell am force-stop com.opera.browser || true
    return $rc
  fi
  adb shell am force-stop com.opera.browser || true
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

if should_run "edge-android"; then
  if ! capture_edge_android; then
    echo "[edge-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "opera-android"; then
  if ! capture_opera_android; then
    echo "[opera-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

exit "$OVERALL_RC"
