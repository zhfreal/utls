#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <fp-capture-bin> <out-dir> [targets-csv: firefox-android,chrome-android,edge-android,opera-android,brave-android,vivaldi-android,samsung-android,yandex-android,360-android,qq-android,android-okhttp]" >&2
  exit 2
fi

FP_CAPTURE="$1"
OUT_DIR="$2"
TARGETS_CSV="${3:-firefox-android,chrome-android,edge-android,opera-android}"

USE_REVERSE="${FP_ANDROID_USE_REVERSE:-0}"
if [[ "$USE_REVERSE" == "1" ]]; then
  SNI_HOST="${FP_ANDROID_SNI_HOST:-fp-capture.127.0.0.1.sslip.io}"
  EXPECTED_SNI_IP="${FP_ANDROID_SNI_IP:-127.0.0.1}"
else
  SNI_HOST="${FP_ANDROID_SNI_HOST:-fp-capture.10.0.2.2.sslip.io}"
  EXPECTED_SNI_IP="${FP_ANDROID_SNI_IP:-10.0.2.2}"
fi
SAMPLES=5
WORK_DIR="$(mktemp -d)"
SERVER_PID=""
REVERSE_PORT=""

cleanup() {
  if [[ -n "$REVERSE_PORT" ]]; then
    adb reverse --remove "tcp:${REVERSE_PORT}" >/dev/null 2>&1 || true
  fi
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

run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${secs}s" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "${secs}s" "$@"
  else
    python3 - "$secs" "$@" <<'PY'
import subprocess, sys
secs = int(sys.argv[1])
try:
    sys.exit(subprocess.run(sys.argv[2:], timeout=secs).returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)
PY
  fi
}

dump_android_debug() {
  local target="$1"
  local pkg="$2"
  echo "[$target] Package info ($pkg):" >&2
  adb shell dumpsys package "$pkg" 2>/dev/null | grep -E 'versionName=|primaryCpuAbi=' | head -n 6 >&2 || true
  echo "[$target] Focused window:" >&2
  adb shell dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 10 >&2 || true
  echo "[$target] UI hierarchy snippet:" >&2
  run_with_timeout 15 adb shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1 || true
  adb shell cat /data/local/tmp/ui.xml 2>/dev/null | head -c 3000 >&2 || true
  echo "" >&2
  echo "[$target] Filtered crash/activity logcat:" >&2
  adb logcat -d -v time AndroidRuntime:E libc:F DEBUG:F ActivityTaskManager:I chromium:E cr_*:E *:S 2>/dev/null | tail -n 60 >&2 || true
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

try_dismiss_onboarding() {
  local target="$1"
  for step in 1 2 3 4 5 6; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      return 0
    fi
    run_with_timeout 30 adb shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1 || true
    local ui_xml
    ui_xml="$(adb shell cat /data/local/tmp/ui.xml 2>/dev/null || true)"
    if [[ -z "$ui_xml" ]]; then
      sleep 2
      continue
    fi
    local coords
    coords="$(python3 - "$ui_xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET

raw = sys.argv[1]
try:
    root = ET.fromstring(raw)
except Exception:
    sys.exit(0)

neg = re.compile(r"(不同意|拒绝|退出|取消|disagree|deny|reject|decline)", re.I)
pat = re.compile(
    r"(\b(continue|accept|agree|get started|start|skip|allow|next|ok|not now|no thanks|dismiss|close|use without|without an account|confirm|done|got it)\b|同意并继续|(?<!不)同意|允许|跳过|立即体验|开始使用|下一步|进入|继续|我知道了|暂不|以后再说|下次再说|仅在使用中允许|确定)",
    re.I,
)

def parse_bounds(b):
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", b or "")
    if not m:
        return None
    x1, y1, x2, y2 = map(int, m.groups())
    if x2 <= x1 or y2 <= y1:
        return None
    return (x1 + x2) // 2, (y1 + y2) // 2

# Build parent map so we can find clickable ancestors of matching text nodes
parent = {c: p for p in root.iter() for c in p}

matches = []
for node in root.iter("node"):
    text = (node.attrib.get("text") or "").strip()
    desc = (node.attrib.get("content-desc") or "").strip()
    rid = (node.attrib.get("resource-id") or "").strip()
    # Skip non-button titles/messages like "Allow X to access all device logs?"
    if any(skip in rid.lower() for skip in ("title", "message", "body", "desc", "header")):
        continue
    if len(text) > 32:
        continue
    label = f"{text} {desc} {rid}".strip()
    if neg.search(f"{text} {desc}") or not pat.search(label):
        continue
    cur = node
    clickable_bounds = None
    while cur is not None:
        if cur.attrib.get("clickable") == "true" and cur.attrib.get("enabled", "true") == "true":
            clickable_bounds = parse_bounds(cur.attrib.get("bounds"))
            if clickable_bounds:
                break
        cur = parent.get(cur)
    if clickable_bounds:
        matches.append((clickable_bounds[0], clickable_bounds[1], text or desc or rid))

if matches:
    cx, cy, lbl = matches[0]
    print(f"{cx} {cy} {lbl}")
PY
)"
    if [[ -n "$coords" ]]; then
      local cx cy lbl
      cx="${coords%% *}"
      local rest="${coords#* }"
      cy="${rest%% *}"
      lbl="${rest#* }"
      echo "[$target] Onboarding tap step ${step} at (${cx}, ${cy}) matching '${lbl}'"
      adb shell input tap "$cx" "$cy" || true
      wait_with_server_poll 5
    else
      break
    fi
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

resolve_chromium_desktop_x64_zip() {
  python3 - <<'PY'
import json, sys, urllib.parse, urllib.request

headers = {"User-Agent": "Mozilla/5.0"}

def fetch_json(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())

target_pos = None
try:
    vh = fetch_json("https://versionhistory.googleapis.com/v1/chrome/platforms/android/channels/stable/versions/all/releases?filter=endtime=none")
    releases = vh.get("releases", [])
    releases.sort(key=lambda r: float(r.get("fraction") or 0), reverse=True)
    preferred_ver = releases[0].get("version") if releases else None
    dash = fetch_json("https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Android&num=10")
    if preferred_ver:
        for d in dash:
            if d.get("version") == preferred_ver and d.get("chromium_main_branch_position"):
                target_pos = int(d["chromium_main_branch_position"])
                break
    if target_pos is None and dash:
        for d in dash:
            if d.get("chromium_main_branch_position"):
                target_pos = int(d["chromium_main_branch_position"])
                break
except Exception as e:
    sys.stderr.write(f"[chrome-android] chromiumdash lookup warning: {e}\n")

chosen_rev = None
if target_pos is not None:
    prefix4 = str(target_pos)[:4]
    list_url = f"https://www.googleapis.com/storage/v1/b/chromium-browser-snapshots/o?delimiter=/&prefix=AndroidDesktop_x64/{prefix4}"
    try:
        listing = fetch_json(list_url)
        revs = []
        for p in listing.get("prefixes", []):
            parts = [x for x in p.split("/") if x]
            if parts and parts[-1].isdigit():
                revs.append(int(parts[-1]))
        if revs:
            revs.sort(key=lambda r: abs(r - target_pos))
            chosen_rev = str(revs[0])
    except Exception as e:
        sys.stderr.write(f"[chrome-android] snapshot prefix lookup warning: {e}\n")

if not chosen_rev:
    req = urllib.request.Request(
        "https://www.googleapis.com/download/storage/v1/b/chromium-browser-snapshots/o/AndroidDesktop_x64%2FLAST_CHANGE?alt=media",
        headers=headers,
    )
    chosen_rev = urllib.request.urlopen(req, timeout=20).read().decode().strip()

zip_url = f"https://www.googleapis.com/download/storage/v1/b/chromium-browser-snapshots/o/AndroidDesktop_x64%2F{chosen_rev}%2Fchrome-android-desktop.zip?alt=media"
print(f"{chosen_rev}|{zip_url}")
PY
}

resolve_aptoide_apk() {
  local pkg="$1"
  local emu_abis="$2"
  local sdk="${3:-35}"
  python3 - "$pkg" "$emu_abis" "$sdk" <<'PY'
import json, struct, sys, urllib.request

pkg = sys.argv[1]
emu_abis = [a.strip() for a in sys.argv[2].split(",") if a.strip()]
sdk = int(sys.argv[3]) if sys.argv[3].isdigit() else 35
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

matched = []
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
    if node.get("aab") is not None:
        sys.stderr.write(f"[aptoide] skip {pkg} ver={ver} (incomplete split AAB)\n")
        continue
    if not path or filesize < 50_000_000:
        sys.stderr.write(f"[aptoide] skip {pkg} ver={ver} size={filesize} (stub or missing path)\n")
        continue
    try:
        abis = peek_zip_abis(path)
    except Exception as e:
        sys.stderr.write(f"[aptoide] peek error for {pkg} ver={ver}: {e}\n")
        continue
    sys.stderr.write(f"[aptoide] candidate {pkg} ver={ver} size={filesize} abis={abis}\n")
    if abis is None:
        continue
    if len(abis) == 0 or any(a in emu_abis for a in abis):
        matched.append(f"{ver}|{path}|")
        if len(matched) >= 3:
            break

if not matched:
    sys.stderr.write(f"[aptoide] no compatible standalone APK found for {pkg} on {emu_abis} (sdk={sdk})\n")
    sys.exit(1)

for line in matched:
    print(line)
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
  curl -fsSL --connect-timeout 20 --max-time 180 --speed-time 30 --speed-limit 200000 --retry 4 -A "Mozilla/5.0" -o "$apk_dir/base.apk" "$base_url" || return 1

  local apks=("$apk_dir/base.apk")
  if [[ -n "$splits_csv" ]]; then
    local idx=0
    local IFS=','
    read -ra split_urls <<< "$splits_csv"
    for su in "${split_urls[@]}"; do
      if [[ -n "$su" ]]; then
        idx=$((idx + 1))
        echo "[$target] Downloading split APK #${idx}: $su"
        curl -fsSL --connect-timeout 20 --max-time 60 --retry 2 -A "Mozilla/5.0" -o "$apk_dir/split-${idx}.apk" "$su" || return 1
        apks+=("$apk_dir/split-${idx}.apk")
      fi
    done
  fi

  if [[ ${#apks[@]} -gt 1 ]]; then
    echo "[$target] Installing ${#apks[@]} APKs via adb install-multiple..."
    if ! run_with_timeout 360 adb install-multiple -r -g "${apks[@]}" 2>&1; then
      echo "[$target] install-multiple failed, retrying with -d..." >&2
      run_with_timeout 360 adb install-multiple -r -d -g "${apks[@]}" || return 1
    fi
  else
    echo "[$target] Installing standalone APK via adb install..."
    if ! run_with_timeout 360 adb install -r -g "${apks[0]}" 2>&1; then
      echo "[$target] adb install failed, retrying with -d..." >&2
      run_with_timeout 360 adb install -r -d -g "${apks[0]}" || return 1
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
if [[ "$RESOLVED_IP" != "$EXPECTED_SNI_IP" ]]; then
  echo "Expected ${SNI_HOST} to resolve to ${EXPECTED_SNI_IP}, got ${RESOLVED_IP}" >&2
  exit 1
fi
echo "[android] Verified ${SNI_HOST} -> ${RESOLVED_IP}"

adb wait-for-device
EMULATOR_ABIS="$(adb shell getprop ro.product.cpu.abilist | tr -d '\r[:space:]')"
EMULATOR_SDK="$(adb shell getprop ro.build.version.sdk | tr -d '\r[:space:]')"
echo "[android] Emulator ABI list: ${EMULATOR_ABIS} (SDK=${EMULATOR_SDK})"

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
  curl -fsSL --connect-timeout 20 --max-time 180 --retry 2 -o "$apk_path" "$apk_url" || return 1
  run_with_timeout 180 adb install -r -g "$apk_path" || return 1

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
  resolved="$(resolve_chromium_desktop_x64_zip)" || return 1
  local rev="${resolved%%|*}"
  local zip_url="${resolved#*|}"
  echo "[$target] Downloading Chromium AndroidDesktop_x64 snapshot rev=${rev}: $zip_url"

  local snap_zip="$WORK_DIR/chrome-android-desktop.zip"
  curl -fsSL --connect-timeout 20 --max-time 240 --retry 2 -o "$snap_zip" "$zip_url" || return 1

  local chrome_apk="$WORK_DIR/ChromePublic.apk"
  python3 - "$snap_zip" "$chrome_apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    target = next((n for n in z.namelist() if n.endswith("/ChromePublic.apk") or n == "ChromePublic.apk"), None)
    if not target:
        raise RuntimeError(f"ChromePublic.apk not found in {z.namelist()[:20]}")
    with z.open(target) as src, open(sys.argv[2], "wb") as dst:
        while True:
            chunk = src.read(1048576)
            if not chunk:
                break
            dst.write(chunk)
PY

  run_with_timeout 180 adb install -r -g "$chrome_apk" || return 1

  local chrome_pkg="org.chromium.chrome"
  if ! adb shell pm path "$chrome_pkg" >/dev/null 2>&1; then
    echo "[$target] $chrome_pkg is not installed" >&2
    return 1
  fi

  local chrome_ver
  chrome_ver="$(adb shell dumpsys package "$chrome_pkg" | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local chrome_arch
  chrome_arch="$(detect_pkg_arch "$chrome_pkg")"
  echo "[$target] Installed $chrome_pkg version=$chrome_ver arch=$chrome_arch"

  adb shell 'echo "_ --disable-fre --no-first-run --disable-quic --no-default-browser-check --disable-field-trial-config" > /data/local/tmp/chrome-command-line'
  adb shell am set-debug-app --persistent "$chrome_pkg" || true

  local view_component=""
  view_component="$(resolve_view_activity "$chrome_pkg" || true)"
  echo "[$target] Resolved VIEW activity: ${view_component:-<package intent>}"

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

  if [[ "$USE_REVERSE" == "1" ]]; then
    adb reverse "tcp:${port}" "tcp:${port}"
    REVERSE_PORT="$port"
  fi

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Chrome"
    if [[ -n "$view_component" ]]; then
      run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p "$chrome_pkg" || true
    else
      run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
        -n "${chrome_pkg}/com.google.android.apps.chrome.Main" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p "$chrome_pkg" || true
    fi
    if [[ "$i" -eq 1 ]]; then
      wait_with_server_poll 15
      if kill -0 "$SERVER_PID" 2>/dev/null; then
        try_dismiss_onboarding "$target"
        wait_with_server_poll 10
      fi
    else
      wait_with_server_poll 8
    fi
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "$chrome_pkg"
    adb shell am force-stop "$chrome_pkg" || true
    return $rc
  fi
  adb shell am force-stop "$chrome_pkg" || true
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

resolve_pureapk_apk() {
  local pkg="$1"
  local abi="${2:-arm64-v8a}"
  local api_level="${3:-29}"
  local resp_file="$WORK_DIR/pureapk-${pkg}.bin"
  curl -fsSL --connect-timeout 15 --max-time 30 --retry 2 \
    -H "User-Agent: okhttp/4.12.0" \
    -H "x-cv: 3172501" \
    -H "x-sv: ${api_level}" \
    -H "x-abis: ${abi}" \
    -H "x-gp: 1" \
    -o "$resp_file" \
    "https://api.pureapk.com/m/v3/cms/app_version?hl=en-US&package_name=${pkg}" || return 1

  python3 - "$pkg" "$abi" "$api_level" "$resp_file" <<'PY'
import re, sys

pkg, abi, api_level, resp_file = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(resp_file, "rb") as f:
    raw = f.read().decode("latin1")

def ver_key(v):
    return tuple(int(p) for p in v.split("."))

versions = sorted(set(re.findall(r"\b\d+(?:\.\d+){3}\b", raw)), key=ver_key, reverse=True)
dl_pat = re.compile(
    r"(X?APKJ)..(https?://[-a-zA-Z0-9@:%._+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b[-a-zA-Z0-9()@:%_+.~#?&/=]*)",
    re.S,
)

monolithic = []
bundles = []
seen_urls = set()
for ver in versions[:10]:
    m_rec = re.search(r"[^\d]" + re.escape(ver) + r":(.{1,8192})", raw, re.S)
    if not m_rec:
        continue
    m_dl = dl_pat.search(m_rec.group(1))
    if not m_dl:
        continue
    kind, dl_url = m_dl.group(1), m_dl.group(2)
    if dl_url in seen_urls:
        continue
    seen_urls.add(dl_url)
    sys.stderr.write(f"[pureapk] candidate {pkg} ver={ver} kind={kind}\n")
    entry = f"{ver}|{kind}|{dl_url}"
    if kind == "APKJ":
        monolithic.append(entry)
    else:
        bundles.append(entry)

results = (monolithic + bundles)[:3]
if not results:
    sys.stderr.write(f"[pureapk] no APK/XAPK candidates found for {pkg} (abi={abi}, sv={api_level})\n")
    sys.exit(1)

for line in results:
    print(line)
PY
}

install_pureapk_apk() {
  local target="$1"
  local pkg="$2"
  local resolved="$3"

  local resolved_ver="${resolved%%|*}"
  local rest="${resolved#*|}"
  local kind="${rest%%|*}"
  local dl_url="${rest#*|}"

  local apk_dir="$WORK_DIR/${target}-pureapk"
  rm -rf "$apk_dir"
  mkdir -p "$apk_dir"
  local pkg_file="$apk_dir/package.bin"

  echo "[$target] Downloading ${kind} ($pkg $resolved_ver) from APKPure API..."
  curl -fsSL --connect-timeout 20 --max-time 240 --speed-time 30 --speed-limit 200000 --retry 3 -H "User-Agent: okhttp/4.12.0" -o "$pkg_file" "$dl_url" || return 1

  local apks=()
  if python3 - "$pkg_file" "$apk_dir" <<'PY'
import os, sys, zipfile
pkg_file, out_dir = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(pkg_file) as z:
    names = z.namelist()
    nested_apks = [n for n in names if n.lower().endswith(".apk") and "/" not in n.strip("/")]
    if nested_apks:
        for n in nested_apks:
            dst = os.path.join(out_dir, os.path.basename(n))
            with z.open(n) as src, open(dst, "wb") as f:
                while True:
                    chunk = src.read(1048576)
                    if not chunk:
                        break
                    f.write(chunk)
        print("XAPK")
    elif "AndroidManifest.xml" in names:
        print("APK")
    else:
        raise RuntimeError(f"Unrecognized archive layout: {names[:10]}")
PY
  then
    :
  else
    return 1
  fi

  local extracted
  extracted="$(find "$apk_dir" -maxdepth 1 -name '*.apk' -type f | sort)"
  if [[ -n "$extracted" ]]; then
    while IFS= read -r f; do
      [[ -n "$f" ]] && apks+=("$f")
    done <<< "$extracted"
    echo "[$target] Installing ${#apks[@]} split APKs from XAPK via adb install-multiple..."
    if ! run_with_timeout 360 adb install-multiple -r -g "${apks[@]}" 2>&1; then
      echo "[$target] install-multiple failed, retrying with -d..." >&2
      run_with_timeout 360 adb install-multiple -r -d -g "${apks[@]}" || return 1
    fi
  else
    mv "$pkg_file" "$apk_dir/base.apk"
    echo "[$target] Installing monolithic APKPure APK via adb install..."
    if ! run_with_timeout 360 adb install -r -g "$apk_dir/base.apk" 2>&1; then
      echo "[$target] adb install failed, retrying with -d..." >&2
      run_with_timeout 360 adb install -r -d -g "$apk_dir/base.apk" || return 1
    fi
  fi
}

capture_edge_android() {
  local target="edge-android"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local capture_timeout="${FP_ANDROID_CAPTURE_TIMEOUT:-240s}"
  local wait_scale="${FP_ANDROID_WAIT_SCALE:-1}"
  local edge_apk="$WORK_DIR/edge.apk"
  local installed=0
  if [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && adb shell pm path com.microsoft.emmx >/dev/null 2>&1; then
    echo "[$target] Using already-installed com.microsoft.emmx on device"
    installed=1
  fi
  if [[ "$installed" -ne 1 && -n "${FP_EDGE_APK_URL:-}" ]]; then
    echo "[$target] Downloading Edge APK from FP_EDGE_APK_URL..."
    if curl -fsSL --connect-timeout 20 --max-time 240 --retry 2 -A "Mozilla/5.0" -o "$edge_apk" "$FP_EDGE_APK_URL" && \
       python3 -c 'import zipfile,sys; zipfile.ZipFile(sys.argv[1]).namelist()' "$edge_apk" >/dev/null 2>&1 && \
       run_with_timeout 240 adb install -r -g "$edge_apk" 2>&1; then
      installed=1
    else
      echo "[$target] FP_EDGE_APK_URL download/install failed, falling back to APKPure/Aptoide..." >&2
    fi
  fi

  if [[ "$installed" -ne 1 ]]; then
    echo "[$target] Resolving latest monolithic Edge arm64-v8a APK from APKPure API..."
    local pureapk_resolved=""
    if pureapk_resolved="$(resolve_pureapk_apk com.microsoft.emmx arm64-v8a 29)"; then
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if install_pureapk_apk "$target" "com.microsoft.emmx" "$line"; then
          installed=1
          break
        fi
        echo "[$target] APKPure API candidate install failed, trying next candidate..." >&2
      done <<< "$pureapk_resolved"
    else
      echo "[$target] APKPure API lookup unavailable, falling back to Aptoide..." >&2
    fi
  fi

  if [[ "$installed" -ne 1 ]]; then
    local resolved
    resolved="$(resolve_aptoide_apk com.microsoft.emmx "$EMULATOR_ABIS" "$EMULATOR_SDK")" || return 1
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      if install_aptoide_apks "$target" "com.microsoft.emmx" "$line"; then
        installed=1
        break
      fi
      echo "[$target] Aptoide candidate install failed, trying next candidate..." >&2
    done <<< "$resolved"
    [[ "$installed" -eq 1 ]] || return 1
  fi

  local edge_ver
  edge_ver="$(adb shell dumpsys package com.microsoft.emmx | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local edge_arch
  edge_arch="$(detect_pkg_arch com.microsoft.emmx)"
  echo "[$target] Installed com.microsoft.emmx version=$edge_ver arch=$edge_arch"

  if [[ "${FP_ANDROID_USE_EXISTING:-0}" != "1" ]]; then
    # Quote the host-resolver-rules value so Chromium's CommandLine parser keeps the space inside MAP.
    adb shell "printf '%s\n' '_ --disable-fre --no-first-run --disable-quic --no-default-browser-check --host-resolver-rules=\"MAP ${SNI_HOST} ${EXPECTED_SNI_IP}\" --js-flags=--jitless' > /data/local/tmp/chrome-command-line"
    adb shell "printf '%s\n' '_ --disable-fre --no-first-run --disable-quic --no-default-browser-check --host-resolver-rules=\"MAP ${SNI_HOST} ${EXPECTED_SNI_IP}\" --js-flags=--jitless' > /data/local/tmp/edge-command-line"
    adb shell "chmod 644 /data/local/tmp/chrome-command-line /data/local/tmp/edge-command-line" || true
    adb shell am set-debug-app --persistent com.microsoft.emmx || true
  fi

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
    -timeout "$capture_timeout" \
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

  if [[ "$USE_REVERSE" == "1" ]]; then
    adb reverse "tcp:${port}" "tcp:${port}"
    REVERSE_PORT="$port"
  fi

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Edge"
    if [[ -n "$view_component" ]]; then
      run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.microsoft.emmx || true
    else
      run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.microsoft.emmx || true
    fi
    if [[ "$i" -eq 1 ]]; then
      wait_with_server_poll $((25 * wait_scale))
      if kill -0 "$SERVER_PID" 2>/dev/null; then
        try_dismiss_onboarding "$target"
        wait_with_server_poll $((15 * wait_scale))
      fi
    else
      wait_with_server_poll $((8 * wait_scale))
    fi
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ -n "$REVERSE_PORT" ]]; then
    adb reverse --remove "tcp:${REVERSE_PORT}" >/dev/null 2>&1 || true
    REVERSE_PORT=""
  fi
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "com.microsoft.emmx"
    [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] || adb shell am force-stop com.microsoft.emmx || true
    return $rc
  fi
  [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] || adb shell am force-stop com.microsoft.emmx || true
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

# Prefer native x86 on x86 emulators, then arm64-v8a, then armeabi-v7a
abi_suffixes = []
if "x86" in emu_abis:
    abi_suffixes.append("_Generic_Opera_x86_LZMA.apk")
if "arm64-v8a" in emu_abis:
    abi_suffixes.append("_Generic_Opera_arm8_LZMA.apk")
if "armeabi-v7a" in emu_abis or "armeabi" in emu_abis:
    abi_suffixes.append("_Generic_Opera_arm7_LZMA.apk")
if not abi_suffixes:
    abi_suffixes = ["_Generic_Opera_x86_LZMA.apk", "_Generic_Opera_arm8_LZMA.apk"]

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
  curl -fsSL --connect-timeout 20 --max-time 180 --retry 2 -o "$opera_apk" "$apk_url" || return 1
  run_with_timeout 180 adb install -r -g "$opera_apk" || return 1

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

  if [[ "$USE_REVERSE" == "1" ]]; then
    adb reverse "tcp:${port}" "tcp:${port}"
    REVERSE_PORT="$port"
  fi

  adb logcat -c || true
  for i in $(seq 1 8); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in Opera"
    if [[ -n "$view_component" ]]; then
      run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.opera.browser || true
    else
      run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p com.opera.browser || \
        run_with_timeout 20 adb shell am start -a android.intent.action.VIEW \
          -n com.opera.browser/com.opera.Opera \
          -d "https://${SNI_HOST}:${port}/sample-${i}" || true
    fi
    if [[ "$i" -eq 1 ]]; then
      wait_with_server_poll 15
      if kill -0 "$SERVER_PID" 2>/dev/null; then
        try_dismiss_onboarding "$target"
        wait_with_server_poll 10
      fi
    else
      wait_with_server_poll 8
    fi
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

resolve_aptoide_apk_url() {
  local pkg="$1"
  python3 - "$pkg" "$EMULATOR_ABIS" <<'PY'
import json, sys, urllib.request

pkg = sys.argv[1]
emu_abis = [a.strip() for a in sys.argv[2].split(",") if a.strip()]
headers = {"User-Agent": "Mozilla/5.0"}

def fetch(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())

def norm_abi(a):
    return a.replace("x86-64", "x86_64").strip()

def matches_emu(cpus):
    if not cpus:
        return True
    norm = [norm_abi(c) for c in cpus]
    return any(c in emu_abis for c in norm)

d = fetch(f"https://ws75.aptoide.com/api/7/app/get/package_name={pkg}")
meta = d.get("nodes", {}).get("meta", {}).get("data", {})
meta_file = meta.get("file", {})
meta_path = meta_file.get("path")
meta_cpus = meta_file.get("hardware", {}).get("cpus") or []

if meta_path and matches_emu(meta_cpus):
    print(meta_path)
    sys.exit(0)

# Fallback: check listed versions for one matching device ABIs
vers = d.get("nodes", {}).get("versions", {}).get("list", [])
for v in vers[:10]:
    vf = v.get("file", {})
    vcpus = vf.get("hardware", {}).get("cpus") or []
    vpath = vf.get("path")
    if vpath and matches_emu(vcpus):
        print(vpath)
        sys.exit(0)

# Last resort: return meta_path even if ABI differs (for native bridge / inspection)
if meta_path:
    print(meta_path)
    sys.exit(0)

sys.stderr.write(f"No Aptoide APK found for {pkg}\n")
sys.exit(1)
PY
}

capture_generic_android_browser() {
  local target="$1"
  local browser_name="$2"
  local pkg="$3"
  local apk_url="$4"
  local cmdline_file="${5:-chrome-command-line}"

  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local wait_scale="${FP_ANDROID_WAIT_SCALE:-1}"
  local capture_timeout="${FP_ANDROID_CAPTURE_TIMEOUT:-240s}"

  local existing_ver=""
  existing_ver="$(adb shell dumpsys package "$pkg" 2>/dev/null | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]' || true)"

  if [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" && -n "$existing_ver" ]]; then
    echo "[$target] Using preinstalled $pkg version=$existing_ver"
  else
    if [[ -z "$apk_url" ]]; then
      echo "[$target] No APK URL provided and $pkg is not preinstalled" >&2
      return 1
    fi
    echo "[$target] Downloading APK: $apk_url"
    local apk_path="$WORK_DIR/${target}.apk"
    curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 -A "Mozilla/5.0 (Linux; Android 14)" -o "$apk_path" "$apk_url" || return 1
    run_with_timeout $((180 * wait_scale)) adb install -r -g "$apk_path" || return 1
  fi

  local pkg_ver
  pkg_ver="$(adb shell dumpsys package "$pkg" | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]')"
  local pkg_arch
  pkg_arch="$(detect_pkg_arch "$pkg")"
  echo "[$target] Installed $pkg version=$pkg_ver arch=$pkg_arch"

  if [[ "${FP_ANDROID_USE_EXISTING:-0}" != "1" && -n "$cmdline_file" ]]; then
    adb shell "echo '_ --disable-fre --no-first-run --disable-quic --no-default-browser-check' > /data/local/tmp/${cmdline_file}" || true
    adb shell am set-debug-app --persistent "$pkg" || true
  fi

  local view_component=""
  view_component="$(resolve_view_activity "$pkg" || true)"
  echo "[$target] Resolved VIEW activity: ${view_component:-<package intent>}"

  local ready_file="$WORK_DIR/${target}.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "$browser_name" \
    -browser-version "${pkg_ver:-unknown}" \
    -os "android" \
    -arch "$pkg_arch" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout "$capture_timeout" \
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

  if [[ "$USE_REVERSE" == "1" ]]; then
    adb reverse "tcp:${port}" "tcp:${port}"
    REVERSE_PORT="$port"
  fi

  adb logcat -c || true
  for i in $(seq 1 9); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Opening sample-${i} in $pkg"
    if [[ -n "$view_component" ]]; then
      run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
        -n "$view_component" \
        -d "https://${SNI_HOST}:${port}/sample-${i}" || \
        run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
          -d "https://${SNI_HOST}:${port}/sample-${i}" -p "$pkg" || true
    else
      run_with_timeout $((30 * wait_scale)) adb shell am start -a android.intent.action.VIEW \
        -d "https://${SNI_HOST}:${port}/sample-${i}" -p "$pkg" || true
    fi
    if [[ "$i" -eq 1 ]]; then
      wait_with_server_poll $((20 * wait_scale))
      if kill -0 "$SERVER_PID" 2>/dev/null; then
        try_dismiss_onboarding "$target"
        wait_with_server_poll $((12 * wait_scale))
      fi
    else
      wait_with_server_poll $((8 * wait_scale))
    fi
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ -n "$REVERSE_PORT" ]]; then
    adb reverse --remove "tcp:${REVERSE_PORT}" >/dev/null 2>&1 || true
    REVERSE_PORT=""
  fi
  if [[ $rc -ne 0 ]]; then
    dump_android_debug "$target" "$pkg"
    [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] || adb shell am force-stop "$pkg" || true
    return $rc
  fi
  [[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] || adb shell am force-stop "$pkg" || true
  echo "[$target] Capture succeeded -> $target_out/canonical.json"
}

is_pkg_installed() {
  local pkg="$1"
  local ver
  ver="$(adb shell dumpsys package "$pkg" 2>/dev/null | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r[:space:]' || true)"
  [[ -n "$ver" ]]
}

capture_brave_android() {
  local apk_url="${FP_BRAVE_APK_URL:-}"
  if [[ -z "$apk_url" ]] && ! ([[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && is_pkg_installed com.brave.browser); then
    apk_url="$(python3 - "$EMULATOR_ABIS" <<'PY'
import json, os, sys, urllib.request

emu_abis = [a.strip() for a in sys.argv[1].split(",") if a.strip()]
headers = {"User-Agent": "Mozilla/5.0", "Accept": "application/vnd.github+json"}
token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
if token:
    headers["Authorization"] = f"Bearer {token}"

req = urllib.request.Request("https://api.github.com/repos/brave/brave-browser/releases/latest", headers=headers)
with urllib.request.urlopen(req, timeout=20) as r:
    data = json.loads(r.read())

prefs = []
if "x86_64" in emu_abis:
    prefs.append("BraveMonox64.apk")
if "arm64-v8a" in emu_abis:
    prefs.extend(["Bravearm64Universal.apk", "BraveMonoarm64.apk"])
if "x86" in emu_abis:
    prefs.append("BraveMonox86.apk")
if "armeabi-v7a" in emu_abis:
    prefs.append("BraveMonoarm.apk")
if not prefs:
    prefs = ["BraveMonox64.apk", "Bravearm64Universal.apk"]

assets = {a["name"]: a["browser_download_url"] for a in data.get("assets", [])}
for p in prefs:
    if p in assets:
        print(assets[p])
        sys.exit(0)

sys.stderr.write(f"No matching Brave APK found for {emu_abis}\n")
sys.exit(1)
PY
)" || return 1
  fi
  capture_generic_android_browser "brave-android" "brave-android" "com.brave.browser" "$apk_url" "chrome-command-line"
}

capture_vivaldi_android() {
  local apk_url="${FP_VIVALDI_APK_URL:-}"
  if [[ -z "$apk_url" ]] && ! ([[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && is_pkg_installed com.vivaldi.browser); then
    apk_url="$(python3 - "$EMULATOR_ABIS" <<'PY'
import re, sys, urllib.request

emu_abis = [a.strip() for a in sys.argv[1].split(",") if a.strip()]
req = urllib.request.Request("https://vivaldi.com/download/", headers={"User-Agent": "Mozilla/5.0"})
html = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")

prefs = []
if "x86_64" in emu_abis:
    prefs.append("_x86-64.apk")
if "arm64-v8a" in emu_abis:
    prefs.append("_arm64-v8a.apk")
if "armeabi-v7a" in emu_abis or "armeabi" in emu_abis:
    prefs.append("_armeabi-v7a.apk")
if not prefs:
    prefs = ["_x86-64.apk", "_arm64-v8a.apk"]

for suf in prefs:
    urls = sorted(set(re.findall(rf'https://downloads\.vivaldi\.com/stable/Vivaldi\.[^"\'<> ]+{re.escape(suf)}', html)))
    if urls:
        print(urls[-1])
        sys.exit(0)

sys.stderr.write(f"Could not find Vivaldi Android APK matching {emu_abis}\n")
sys.exit(1)
PY
)" || return 1
  fi
  capture_generic_android_browser "vivaldi-android" "vivaldi-android" "com.vivaldi.browser" "$apk_url" "chrome-command-line"
}

capture_samsung_android() {
  local apk_url="${FP_SAMSUNG_APK_URL:-}"
  if [[ -z "$apk_url" ]] && ! ([[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && is_pkg_installed com.sec.android.app.sbrowser); then
    apk_url="$(resolve_aptoide_apk_url com.sec.android.app.sbrowser)" || return 1
  fi
  capture_generic_android_browser "samsung-android" "samsung-android" "com.sec.android.app.sbrowser" "$apk_url" ""
}

capture_yandex_android() {
  local apk_url="${FP_YANDEX_APK_URL:-}"
  if [[ -z "$apk_url" ]] && ! ([[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && is_pkg_installed com.yandex.browser); then
    apk_url="$(python3 - <<'PY'
import re, urllib.request
fallback = "https://download.cdn.yandex.net/browser-mobile-distrib/browser-26.03.06.0072.apk"
try:
    req = urllib.request.Request("https://browser.yandex.ru/mobile/android/", headers={"User-Agent": "Mozilla/5.0"})
    html = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
    m = re.search(r'https://download\.cdn\.yandex\.net/browser-mobile-distrib/[^"\'<> ]+\.apk', html)
    if m:
        print(m.group(0))
        raise SystemExit(0)
except Exception:
    pass
print(fallback)
PY
)"
  fi
  capture_generic_android_browser "yandex-android" "yandex-android" "com.yandex.browser" "$apk_url" "chrome-command-line"
}

capture_360_android() {
  local apk_url="${FP_360_APK_URL:-}"
  if [[ -z "$apk_url" ]] && ! ([[ "${FP_ANDROID_USE_EXISTING:-0}" == "1" ]] && is_pkg_installed com.qihoo.browser); then
    apk_url="$(python3 - <<'PY'
import re, urllib.request
fallback = "https://msedl.360safe.com/360mse/v32/360mse_17104510.apk"
try:
    req = urllib.request.Request("https://mse.360.cn/", headers={"User-Agent": "Mozilla/5.0"})
    html = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
    urls = sorted(set(re.findall(r'https?://[^"\'<> ]+360mse[^"\'<> ]+\.apk', html)))
    if urls:
        print(urls[-1].replace("http://", "https://"))
        raise SystemExit(0)
except Exception:
    pass
print(fallback)
PY
)"
  fi
  capture_generic_android_browser "360-android" "360-android" "com.qihoo.browser" "$apk_url" ""
}

capture_qq_android() {
  local apk_url="${FP_QQ_APK_URL:-https://mdc.html5.qq.com/directdown?app=qqbrowser&channel=11505&is64=true}"
  capture_generic_android_browser "qq-android" "qq-android" "com.tencent.mtt" "$apk_url" ""
}

capture_android_okhttp() {
  local target="android-okhttp"
  local target_out="$OUT_DIR/$target"
  mkdir -p "$target_out"

  local okhttp_ver="${FP_OKHTTP_VERSION:-4.12.0}"
  local okio_ver="${FP_OKIO_VERSION:-3.9.1}"
  local kotlin_ver="${FP_KOTLIN_VERSION:-1.9.24}"

  local d8_bin=""
  for root in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" "/usr/local/lib/android/sdk" "$HOME/Android/Sdk"; do
    if [[ -n "$root" && -d "$root/build-tools" ]]; then
      d8_bin="$(find "$root/build-tools" -maxdepth 2 -name d8 -type f 2>/dev/null | sort -V | tail -n 1 || true)"
      if [[ -n "$d8_bin" ]]; then
        break
      fi
    fi
  done
  if [[ -z "$d8_bin" ]]; then
    d8_bin="$(command -v d8 2>/dev/null || true)"
  fi
  if [[ -z "$d8_bin" || ! -x "$d8_bin" ]]; then
    echo "[$target] Android SDK d8 not found; cannot build OkHttp DEX probe" >&2
    return 1
  fi

  local probe_dir="$WORK_DIR/okhttp-probe"
  mkdir -p "$probe_dir/classes" "$probe_dir/dex"
  local okhttp_jar="$probe_dir/okhttp.jar"
  local okio_jar="$probe_dir/okio.jar"
  local kotlin_jar="$probe_dir/kotlin-stdlib.jar"
  local android_jar=""
  for root in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" "/usr/local/lib/android/sdk" "$HOME/Android/Sdk"; do
    if [[ -n "$root" && -d "$root/platforms" ]]; then
      android_jar="$(find "$root/platforms" -maxdepth 2 -name android.jar -type f 2>/dev/null | sort -V | tail -n 1 || true)"
      if [[ -n "$android_jar" ]]; then
        break
      fi
    fi
  done

  echo "[$target] Downloading OkHttp ${okhttp_ver} + Okio ${okio_ver} + Kotlin ${kotlin_ver} from Maven Central"
  curl -fsSL -o "$okhttp_jar" "https://repo1.maven.org/maven2/com/squareup/okhttp3/okhttp/${okhttp_ver}/okhttp-${okhttp_ver}.jar" || return 1
  curl -fsSL -o "$okio_jar" "https://repo1.maven.org/maven2/com/squareup/okio/okio-jvm/${okio_ver}/okio-jvm-${okio_ver}.jar" || return 1
  curl -fsSL -o "$kotlin_jar" "https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/${kotlin_ver}/kotlin-stdlib-${kotlin_ver}.jar" || return 1

  cat > "$probe_dir/OkHttpProbe.java" <<'JAVA'
import java.util.concurrent.TimeUnit;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class OkHttpProbe {
    public static void main(String[] args) {
        if (args.length < 1) {
            System.exit(2);
        }
        OkHttpClient client = new OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build();
        try (Response resp = client.newCall(new Request.Builder().url(args[0]).build()).execute()) {
            // fp-capture closes right after reading ClientHello
        } catch (Throwable ignored) {
        } finally {
            client.dispatcher().executorService().shutdown();
            client.connectionPool().evictAll();
        }
    }
}
JAVA

  javac --release 8 -cp "${okhttp_jar}:${okio_jar}:${kotlin_jar}" -d "$probe_dir/classes" "$probe_dir/OkHttpProbe.java" || return 1
  (cd "$probe_dir/classes" && jar cf "$probe_dir/probe.jar" OkHttpProbe.class) || return 1

  local d8_args=(--min-api 26 --output "$probe_dir/dex")
  if [[ -n "$android_jar" ]]; then
    d8_args+=(--lib "$android_jar")
  fi
  "$d8_bin" "${d8_args[@]}" "$probe_dir/probe.jar" "$okhttp_jar" "$okio_jar" "$kotlin_jar" || return 1
  adb push "$probe_dir/dex/classes.dex" /data/local/tmp/okhttp-probe.dex >/dev/null || return 1

  local android_rel
  android_rel="$(adb shell getprop ro.build.version.release | tr -d '\r[:space:]')"
  local android_api
  android_api="$(adb shell getprop ro.build.version.sdk | tr -d '\r[:space:]')"
  local device_abi
  device_abi="$(adb shell getprop ro.product.cpu.abi | tr -d '\r[:space:]')"
  local device_arch="x86_64"
  case "$device_abi" in
    arm64-v8a) device_arch="arm64" ;;
    armeabi-v7a|armeabi) device_arch="arm" ;;
    x86_64) device_arch="x86_64" ;;
    x86) device_arch="x86" ;;
  esac
  local ver_str="Android ${android_rel} (API ${android_api}) / OkHttp ${okhttp_ver}"
  echo "[$target] Running real Conscrypt+OkHttp probe: $ver_str arch=$device_arch"

  local ready_file="$WORK_DIR/okhttp.addr"
  "$FP_CAPTURE" capture \
    -target "$target" \
    -browser "android-okhttp" \
    -browser-version "$ver_str" \
    -os "android" \
    -arch "$device_arch" \
    -listen "0.0.0.0:0" \
    -ready-file "$ready_file" \
    -expected-sni "$SNI_HOST" \
    -samples "$SAMPLES" \
    -timeout 120s \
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

  if [[ "$USE_REVERSE" == "1" ]]; then
    adb reverse "tcp:${port}" "tcp:${port}"
    REVERSE_PORT="$port"
  fi

  for i in $(seq 1 7); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    echo "[$target] Running OkHttp sample-${i}"
    run_with_timeout 20 adb shell "CLASSPATH=/data/local/tmp/okhttp-probe.dex app_process /system/bin OkHttpProbe https://${SNI_HOST}:${port}/sample-${i}" || true
    sleep 1
  done

  local rc=0
  wait "$SERVER_PID" || rc=$?
  SERVER_PID=""
  if [[ -n "$REVERSE_PORT" ]]; then
    adb reverse --remove "tcp:${REVERSE_PORT}" >/dev/null 2>&1 || true
    REVERSE_PORT=""
  fi
  adb shell rm -f /data/local/tmp/okhttp-probe.dex >/dev/null 2>&1 || true
  if [[ $rc -ne 0 ]]; then
    echo "[$target] OkHttp probe failed (rc=$rc)" >&2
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

if should_run "brave-android"; then
  if ! capture_brave_android; then
    echo "[brave-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "vivaldi-android"; then
  if ! capture_vivaldi_android; then
    echo "[vivaldi-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "samsung-android"; then
  if ! capture_samsung_android; then
    echo "[samsung-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "yandex-android"; then
  if ! capture_yandex_android; then
    echo "[yandex-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "360-android"; then
  if ! capture_360_android; then
    echo "[360-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "qq-android"; then
  if ! capture_qq_android; then
    echo "[qq-android] capture failed" >&2
    OVERALL_RC=1
  fi
fi

if should_run "android-okhttp"; then
  if ! capture_android_okhttp; then
    echo "[android-okhttp] capture failed" >&2
    OVERALL_RC=1
  fi
fi

exit "$OVERALL_RC"
