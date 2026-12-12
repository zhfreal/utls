#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <target: chrome-linux|firefox-linux|opera-linux|edge-linux> <fp-capture-bin> <out-dir>" >&2
  exit 2
fi

TARGET="$1"
FP_CAPTURE="$2"
OUT_DIR="$3"
SNI_HOST="${FP_SNI_HOST:-fp-capture.example.test}"
BROWSER_TIMEOUT="${FP_BROWSER_TIMEOUT:-12s}"
SAMPLES=5

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d)"
PROFILE_ROOT="${FP_PROFILE_ROOT:-$WORK_DIR}"
mkdir -p "$PROFILE_ROOT"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

ensure_hosts_entry() {
  if python3 -c 'import socket, sys; sys.exit(0 if socket.gethostbyname(sys.argv[1]) == "127.0.0.1" else 1)' "$SNI_HOST" 2>/dev/null; then
    return 0
  fi
  if ! grep -qE "[[:space:]]${SNI_HOST}([[:space:]]|$)" /etc/hosts; then
    echo "127.0.0.1 ${SNI_HOST}" | sudo tee -a /etc/hosts >/dev/null
  fi
}

install_xvfb_if_needed() {
  if ! command -v xvfb-run >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xvfb curl gnupg ca-certificates
  fi
}

install_chrome() {
  if ! command -v google-chrome >/dev/null 2>&1; then
    curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | sudo gpg --dearmor --yes -o /usr/share/keyrings/google-chrome.gpg
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" \
      | sudo tee /etc/apt/sources.list.d/google-chrome.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq google-chrome-stable
  fi
}

install_firefox() {
  local fx_bin="/opt/firefox/firefox"
  if [[ ! -x "$fx_bin" ]]; then
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libgtk-3-0 libdbus-glib-1-2 libxtst6 xz-utils bzip2 curl
    local tarball="$WORK_DIR/firefox.tar.xz"
    curl -fsSL -o "$tarball" "https://download.mozilla.org/?product=firefox-latest-ssl&os=linux64&lang=en-US"
    sudo rm -rf /opt/firefox
    sudo mkdir -p /opt/firefox
    if tar -tf "$tarball" >/dev/null 2>&1; then
      sudo tar -xf "$tarball" -C /opt
    else
      echo "Failed to extract downloaded Firefox archive" >&2
      exit 1
    fi
  fi
}

install_opera() {
  if ! command -v opera >/dev/null 2>&1; then
    curl -fsSL https://deb.opera.com/archive.key | sudo gpg --dearmor --yes -o /usr/share/keyrings/opera-browser.gpg
    echo "deb [signed-by=/usr/share/keyrings/opera-browser.gpg] https://deb.opera.com/opera-stable/ stable non-free" \
      | sudo tee /etc/apt/sources.list.d/opera-stable.list >/dev/null
    sudo apt-get update -qq
    echo "opera-stable opera-stable/add-deb-source boolean false" | sudo debconf-set-selections
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gsettings-desktop-schemas opera-stable
  fi
}

install_edge() {
  if ! command -v microsoft-edge >/dev/null 2>&1; then
    curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | sudo gpg --dearmor --yes -o /usr/share/keyrings/microsoft-edge.gpg
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-edge.gpg] https://packages.microsoft.com/repos/edge stable main" \
      | sudo tee /etc/apt/sources.list.d/microsoft-edge.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq microsoft-edge-stable
  fi
}

install_xvfb_if_needed
ensure_hosts_entry

BROWSER=""
BROWSER_BIN=""
BROWSER_VERSION=""

case "$TARGET" in
  chrome-linux)
    BROWSER="chrome"
    install_chrome
    BROWSER_BIN="$(command -v google-chrome)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | awk '{print $NF}')"
    ;;
  firefox-linux)
    BROWSER="firefox"
    if [[ -n "${FP_FIREFOX_BIN:-}" && -x "${FP_FIREFOX_BIN}" ]]; then
      BROWSER_BIN="${FP_FIREFOX_BIN}"
    else
      install_firefox
      BROWSER_BIN="/opt/firefox/firefox"
    fi
    BROWSER_VERSION="$("$BROWSER_BIN" --version | awk '{print $NF}')"
    ;;
  opera-linux)
    BROWSER="opera"
    install_opera
    BROWSER_BIN="$(command -v opera)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | awk '{print $NF}')"
    ;;
  edge-linux)
    BROWSER="edge"
    install_edge
    BROWSER_BIN="$(command -v microsoft-edge)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | awk '{print $NF}')"
    ;;
  *)
    echo "Unsupported Linux target: $TARGET" >&2
    exit 2
    ;;
esac

echo "[$TARGET] Browser=$BROWSER Version=$BROWSER_VERSION"

READY_FILE="$WORK_DIR/server.addr"
"$FP_CAPTURE" capture \
  -target "$TARGET" \
  -browser "$BROWSER" \
  -browser-version "$BROWSER_VERSION" \
  -os linux \
  -arch amd64 \
  -listen "127.0.0.1:0" \
  -ready-file "$READY_FILE" \
  -expected-sni "$SNI_HOST" \
  -samples "$SAMPLES" \
  -timeout 120s \
  -artifact-dir "$OUT_DIR" &
SERVER_PID=$!

PORT=""
for _ in $(seq 1 150); do
  if [[ -s "$READY_FILE" ]]; then
    ADDR="$(tr -d '[:space:]' < "$READY_FILE")"
    PORT="${ADDR##*:}"
    if [[ -n "$PORT" ]]; then
      break
    fi
  fi
  sleep 0.1
done

if [[ -z "$PORT" ]]; then
  echo "[$TARGET] fp-capture server failed to become ready" >&2
  exit 1
fi

echo "[$TARGET] Capture server listening on port $PORT"

for i in $(seq 1 7); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi

  PROFILE_DIR="$PROFILE_ROOT/profile-$i"
  mkdir -p "$PROFILE_DIR"
  URL="https://${SNI_HOST}:${PORT}/sample-${i}"

  if [[ "$BROWSER" == "firefox" ]]; then
    cat > "$PROFILE_DIR/user.js" <<'EOF'
user_pref("network.http.http3.enable", false);
user_pref("network.proxy.type", 0);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
EOF
    env -u WAYLAND_DISPLAY -u DISPLAY timeout -k 2s "$BROWSER_TIMEOUT" "$BROWSER_BIN" \
      --headless \
      --no-remote \
      --profile "$PROFILE_DIR" \
      --screenshot "$PROFILE_DIR/shot.png" \
      "$URL" >/dev/null 2>&1 || true
  elif [[ "$BROWSER" == "opera" ]]; then
    if [[ "$i" -le 5 ]]; then
      env -u WAYLAND_DISPLAY -u DISPLAY timeout -k 2s "$BROWSER_TIMEOUT" "$BROWSER_BIN" \
        --headless=new \
        --dump-dom \
        --no-proxy-server \
        --user-data-dir="$PROFILE_DIR" \
        --host-resolver-rules="MAP ${SNI_HOST} 127.0.0.1" \
        --no-first-run \
        --no-default-browser-check \
        --disable-gpu \
        --disable-quic \
        --disable-background-networking \
        --disable-crash-reporter \
        --no-sandbox \
        "$URL" >"$WORK_DIR/opera-$i.log" 2>&1 || true
    else
      env -u WAYLAND_DISPLAY timeout -k 2s "$BROWSER_TIMEOUT" xvfb-run -a "$BROWSER_BIN" \
        --ozone-platform=x11 \
        --no-proxy-server \
        --user-data-dir="$PROFILE_DIR" \
        --host-resolver-rules="MAP ${SNI_HOST} 127.0.0.1" \
        --no-first-run \
        --no-default-browser-check \
        --disable-gpu \
        --disable-quic \
        --disable-background-networking \
        --disable-crash-reporter \
        --no-sandbox \
        "$URL" >"$WORK_DIR/opera-$i.log" 2>&1 || true
    fi
  else
    env -u WAYLAND_DISPLAY -u DISPLAY timeout -k 2s "$BROWSER_TIMEOUT" "$BROWSER_BIN" \
      --headless=new \
      --dump-dom \
      --no-proxy-server \
      --user-data-dir="$PROFILE_DIR" \
      --host-resolver-rules="MAP ${SNI_HOST} 127.0.0.1" \
      --no-first-run \
      --no-default-browser-check \
      --disable-gpu \
      --disable-quic \
      --disable-background-networking \
      --no-sandbox \
      "$URL" >/dev/null 2>&1 || true
  fi
done

if ! wait "$SERVER_PID"; then
  SERVER_PID=""
  if [[ "$BROWSER" == "opera" && -f "$WORK_DIR/opera-1.log" ]]; then
    echo "[$TARGET] Opera stderr (attempt 1):" >&2
    head -n 40 "$WORK_DIR/opera-1.log" >&2 || true
  fi
  exit 1
fi
SERVER_PID=""
echo "[$TARGET] Capture succeeded -> $OUT_DIR/canonical.json"
