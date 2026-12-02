#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <target: safari-macos|ios-safari-simulator> <fp-capture-bin> <out-dir>" >&2
  exit 2
fi

TARGET="$1"
FP_CAPTURE="$2"
OUT_DIR="$3"
SNI_HOST="fp-capture.example.test"
SAMPLES=5

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d)"
SERVER_PID=""
SIM_UDID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ "$TARGET" == "safari-macos" ]]; then
    osascript -e 'quit app "Safari"' >/dev/null 2>&1 || true
    killall Safari >/dev/null 2>&1 || true
  elif [[ -n "$SIM_UDID" ]]; then
    xcrun simctl shutdown "$SIM_UDID" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

ensure_hosts_entry() {
  if ! grep -qE "[[:space:]]${SNI_HOST}([[:space:]]|$)" /etc/hosts; then
    echo "127.0.0.1 ${SNI_HOST}" | sudo tee -a /etc/hosts >/dev/null
    sudo dscacheutil -flushcache || true
    sudo killall -HUP mDNSResponder || true
  fi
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

ensure_hosts_entry
ARCH_NAME="$(uname -m)"
if [[ "$ARCH_NAME" == "x86_64" ]]; then
  ARCH_NAME="amd64"
fi

case "$TARGET" in
  safari-macos)
    SAFARI_VER="$(defaults read /Applications/Safari.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "unknown")"
    MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo "unknown")"
    BROWSER_VER="${SAFARI_VER} (macOS ${MACOS_VER})"
    echo "[$TARGET] Safari=$BROWSER_VER"

    READY_FILE="$WORK_DIR/server.addr"
    "$FP_CAPTURE" capture \
      -target "$TARGET" \
      -browser "safari" \
      -browser-version "$BROWSER_VER" \
      -os "macos" \
      -arch "$ARCH_NAME" \
      -listen "127.0.0.1:0" \
      -ready-file "$READY_FILE" \
      -expected-sni "$SNI_HOST" \
      -samples "$SAMPLES" \
      -timeout 120s \
      -artifact-dir "$OUT_DIR" &
    SERVER_PID=$!

    PORT="$(wait_for_port "$READY_FILE")"
    if [[ -z "$PORT" ]]; then
      echo "[$TARGET] fp-capture server failed to become ready" >&2
      exit 1
    fi

    for i in $(seq 1 7); do
      if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        break
      fi
      open -a Safari "https://${SNI_HOST}:${PORT}/sample-${i}" || true
      sleep 3
    done

    wait "$SERVER_PID"
    SERVER_PID=""
    echo "[$TARGET] Capture succeeded -> $OUT_DIR/canonical.json"
    ;;

  ios-safari-simulator)
    SIM_INFO="$(python3 - <<'PY'
import json, re, subprocess, sys

raw = subprocess.check_output(["xcrun", "simctl", "list", "-j"], text=True)
data = json.loads(raw)

def parse_ver(name):
    nums = [int(x) for x in re.findall(r"\d+", name)]
    return tuple(nums)

runtimes = []
for rt in data.get("runtimes", []):
    if not rt.get("isAvailable", False):
        continue
    name = rt.get("name", "")
    ident = rt.get("identifier", "")
    if "iOS" in name or "iOS" in ident:
        runtimes.append((parse_ver(name or ident), ident, name, rt.get("version", "")))

if not runtimes:
    sys.stderr.write("No available iOS Simulator runtime found\n")
    sys.exit(1)

runtimes.sort(reverse=True)
_, rt_id, rt_name, rt_ver = runtimes[0]

devices = data.get("devices", {}).get(rt_id, [])
iphone_devices = [d for d in devices if d.get("isAvailable", False) and "iPhone" in d.get("name", "")]
if not iphone_devices:
    iphone_devices = [d for d in devices if d.get("isAvailable", False)]

if not iphone_devices:
    sys.stderr.write(f"No available Simulator device for runtime {rt_id}\n")
    sys.exit(1)

# Prefer newer Pro or standard iPhone models
iphone_devices.sort(key=lambda d: d.get("name", ""), reverse=True)
chosen = iphone_devices[0]
print(f"{chosen['udid']}|{rt_ver or rt_name}|{chosen['name']}")
PY
)"

    SIM_UDID="${SIM_INFO%%|*}"
    REST="${SIM_INFO#*|}"
    IOS_VER="${REST%%|*}"
    DEV_NAME="${REST#*|}"

    echo "[$TARGET] Booting $DEV_NAME ($SIM_UDID, iOS $IOS_VER)"
    xcrun simctl boot "$SIM_UDID" >/dev/null 2>&1 || true
    xcrun simctl bootstatus "$SIM_UDID" -b

    READY_FILE="$WORK_DIR/server.addr"
    "$FP_CAPTURE" capture \
      -target "$TARGET" \
      -browser "ios-safari" \
      -browser-version "iOS ${IOS_VER} Simulator (${DEV_NAME})" \
      -os "ios-simulator" \
      -arch "$ARCH_NAME" \
      -listen "127.0.0.1:0" \
      -ready-file "$READY_FILE" \
      -expected-sni "$SNI_HOST" \
      -samples "$SAMPLES" \
      -timeout 120s \
      -artifact-dir "$OUT_DIR" &
    SERVER_PID=$!

    PORT="$(wait_for_port "$READY_FILE")"
    if [[ -z "$PORT" ]]; then
      echo "[$TARGET] fp-capture server failed to become ready" >&2
      exit 1
    fi

    for i in $(seq 1 8); do
      if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        break
      fi
      xcrun simctl openurl "$SIM_UDID" "https://${SNI_HOST}:${PORT}/sample-${i}" || true
      sleep 4
    done

    wait "$SERVER_PID"
    SERVER_PID=""
    echo "[$TARGET] Capture succeeded -> $OUT_DIR/canonical.json"
    ;;

  *)
    echo "Unsupported macOS target: $TARGET" >&2
    exit 2
    ;;
esac
