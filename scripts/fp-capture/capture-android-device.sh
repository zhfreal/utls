#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

TARGETS="qq-android"
OUT_DIR="$REPO_ROOT/_out/android-device"
SERIAL="${ANDROID_SERIAL:-}"
FP_CAPTURE_BIN=""
USE_EXISTING=0
DO_MERGE=0
FORCE_MERGE=0
ALLOW_NON_ARM=0
SNI_HOST="${FP_ANDROID_SNI_HOST:-}"
SNI_IP="${FP_ANDROID_SNI_IP:-}"

usage() {
  cat <<'EOF'
Capture Android browser TLS fingerprints via a connected physical ARM phone/tablet over ADB.

Usage:
  ./scripts/fp-capture/capture-android-device.sh [options]

Options:
  --targets <csv>       Comma-separated targets to capture (default: qq-android)
                        Supported: qq-android, edge-android, samsung-android, yandex-android,
                                   360-android, chrome-android, firefox-android, opera-android,
                                   brave-android, vivaldi-android, android-okhttp, all
  --serial <id>         ADB device serial (default: auto-detect single connected device)
  --out-dir <dir>       Output directory for raw captures (default: _out/android-device)
  --fp-capture <path>   Path to prebuilt fp-capture binary (default: build via go build)
  --use-existing        Use already-installed browser APKs on the device instead of downloading
  --merge               Merge captured canonical.json into fingerprints/ after capture
  --force               Pass -force to fp-capture merge (requires --merge)
  --sni-host <host>     Override SNI hostname (default: fp-capture.127.0.0.1.sslip.io)
  --sni-ip <ip>         Override expected SNI IP (default: 127.0.0.1)
  --allow-non-arm       Allow non-ARM devices or emulators (not recommended for qq-android)
  -h, --help            Show this help message

Examples:
  # Capture QQ Browser on a USB-connected ARM64 Android phone/tablet:
  ./scripts/fp-capture/capture-android-device.sh

  # Use already-installed QQ Browser and merge into fingerprints/:
  ./scripts/fp-capture/capture-android-device.sh --use-existing --merge

  # Capture multiple ARM Android browsers on a specific device:
  ./scripts/fp-capture/capture-android-device.sh --serial R58M123456A --targets qq-android,samsung-android,360-android --merge
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets)
      TARGETS="$2"
      shift 2
      ;;
    --serial)
      SERIAL="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --fp-capture)
      FP_CAPTURE_BIN="$2"
      shift 2
      ;;
    --use-existing)
      USE_EXISTING=1
      shift
      ;;
    --merge)
      DO_MERGE=1
      shift
      ;;
    --force)
      FORCE_MERGE=1
      shift
      ;;
    --sni-host)
      SNI_HOST="$2"
      shift 2
      ;;
    --sni-ip)
      SNI_IP="$2"
      shift 2
      ;;
    --allow-non-arm)
      ALLOW_NON_ARM=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v adb >/dev/null 2>&1; then
  echo "Error: adb not found in PATH. Install Android platform-tools first." >&2
  exit 1
fi

adb start-server >/dev/null 2>&1 || true

# Resolve target physical device serial.
if [[ -z "$SERIAL" ]]; then
  READY_DEVICES=()
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "$ALLOW_NON_ARM" != "1" && "$d" == emulator-* ]]; then
      continue
    fi
    READY_DEVICES+=("$d")
  done < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')

  if [[ ${#READY_DEVICES[@]} -eq 0 ]]; then
    echo "Error: no authorized physical Android device found via adb." >&2
    echo "Connect an ARM phone/tablet with USB debugging enabled (or wireless adb) and check 'adb devices':" >&2
    adb devices -l >&2 || true
    exit 1
  elif [[ ${#READY_DEVICES[@]} -gt 1 ]]; then
    echo "Error: multiple Android devices connected; pass --serial <id>:" >&2
    adb devices -l >&2 || true
    exit 1
  fi
  SERIAL="${READY_DEVICES[0]}"
fi

export ANDROID_SERIAL="$SERIAL"

STATE="$(adb get-state 2>/dev/null | tr -d '\r[:space:]' || true)"
if [[ "$STATE" != "device" ]]; then
  echo "Error: device '$SERIAL' is not ready (state='${STATE:-unknown}'). Check USB debugging authorization." >&2
  exit 1
fi

MODEL="$(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r' || echo "unknown")"
ANDROID_REL="$(adb shell getprop ro.build.version.release 2>/dev/null | tr -d '\r' || echo "unknown")"
SDK_INT="$(adb shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r' || echo "unknown")"
ABI_LIST="$(adb shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r[:space:]' || true)"
if [[ -z "$ABI_LIST" ]]; then
  ABI_LIST="$(adb shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r[:space:]' || echo "unknown")"
fi

echo "[device] Serial:  $SERIAL"
echo "[device] Model:   $MODEL (Android $ANDROID_REL, SDK $SDK_INT)"
echo "[device] ABIs:    $ABI_LIST"
echo "[device] Targets: $TARGETS"

if [[ "$ALLOW_NON_ARM" != "1" && "$ABI_LIST" != *arm64-v8a* && "$ABI_LIST" != *armeabi-v7a* ]]; then
  echo "Error: device '$SERIAL' reports non-ARM ABIs ($ABI_LIST). Pass --allow-non-arm to override." >&2
  exit 1
fi

# Warn if the screen is locked so the user can unlock before onboarding/capture.
WAKE_STATE="$(adb shell dumpsys power 2>/dev/null | grep -E 'mWakefulness=|Display Power: state=' | head -n 1 || true)"
if [[ "$WAKE_STATE" == *Asleep* || "$WAKE_STATE" == *OFF* ]]; then
  echo "[device] Warning: device screen appears to be off/locked ($WAKE_STATE). Please unlock the screen for browser capture." >&2
fi

TMP_BIN=""
cleanup() {
  if [[ -n "$TMP_BIN" && -f "$TMP_BIN" ]]; then
    rm -f "$TMP_BIN"
  fi
}
trap cleanup EXIT

if [[ -z "$FP_CAPTURE_BIN" ]]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "Error: go not found in PATH and --fp-capture was not specified." >&2
    exit 1
  fi
  TMP_BIN="$(mktemp /tmp/fp-capture.XXXXXX)"
  echo "[device] Building fp-capture -> $TMP_BIN"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -o "$TMP_BIN" ./cmd/fp-capture)
  FP_CAPTURE_BIN="$TMP_BIN"
fi

mkdir -p "$OUT_DIR"

export FP_ANDROID_USE_REVERSE=1
export FP_ANDROID_USE_EXISTING="$USE_EXISTING"
if [[ -n "$SNI_HOST" ]]; then
  export FP_ANDROID_SNI_HOST="$SNI_HOST"
fi
if [[ -n "$SNI_IP" ]]; then
  export FP_ANDROID_SNI_IP="$SNI_IP"
fi

echo "[device] Starting capture via adb reverse (output -> $OUT_DIR)"
"$SCRIPT_DIR/capture-android.sh" "$FP_CAPTURE_BIN" "$OUT_DIR" "$TARGETS"

# Print concise summary of captured canonical.json artifacts.
if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT_DIR" <<'PY'
import glob, json, os, sys

out_dir = sys.argv[1]
files = sorted(glob.glob(os.path.join(out_dir, "*", "canonical.json")))
if not files:
    sys.exit(0)
print("\n[device] Captured fingerprints:")
for path in files:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        meta = data.get("meta", {})
        hashes = data.get("hashes", {})
        print(
            f"  - {meta.get('target', os.path.basename(os.path.dirname(path)))}: "
            f"version={meta.get('browser_version', 'unknown')} "
            f"arch={meta.get('arch', 'unknown')} "
            f"JA4={hashes.get('ja4', 'unknown')} "
            f"({path})"
        )
    except Exception as e:
        print(f"  - {path} (failed to parse: {e})")
PY
fi

if [[ "$DO_MERGE" == "1" ]]; then
  MERGE_ARGS=(-input-dir "$OUT_DIR" -fingerprints-dir "$REPO_ROOT/fingerprints")
  if [[ "$FORCE_MERGE" == "1" ]]; then
    MERGE_ARGS+=(-force)
  fi
  echo "[device] Merging captured fingerprints into $REPO_ROOT/fingerprints"
  "$FP_CAPTURE_BIN" merge "${MERGE_ARGS[@]}"
fi
