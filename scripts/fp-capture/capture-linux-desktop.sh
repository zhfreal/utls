#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <target: chrome-linux|firefox-linux|opera-linux|edge-linux|brave-linux|vivaldi-linux|yandex-linux|qq-linux> <fp-capture-bin> <out-dir>" >&2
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

install_brave() {
  if ! command -v brave-browser >/dev/null 2>&1; then
    curl -fsSL https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg \
      | sudo tee /usr/share/keyrings/brave-browser-archive-keyring.gpg >/dev/null
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/brave-browser-archive-keyring.gpg] https://brave-browser-apt-release.s3.brave.com/ stable main" \
      | sudo tee /etc/apt/sources.list.d/brave-browser-release.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq brave-browser
  fi
}

install_vivaldi() {
  if ! command -v vivaldi-stable >/dev/null 2>&1; then
    curl -fsSL https://repo.vivaldi.com/archive/linux_signing_key.pub | sudo gpg --dearmor --yes -o /usr/share/keyrings/vivaldi-browser.gpg
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/vivaldi-browser.gpg] https://repo.vivaldi.com/archive/deb/ stable main" \
      | sudo tee /etc/apt/sources.list.d/vivaldi-archive.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vivaldi-stable
  fi
}

install_yandex() {
  if ! command -v yandex-browser-stable >/dev/null 2>&1; then
    curl -fsSL https://repo.yandex.ru/yandex-browser/YANDEX-BROWSER-KEY.GPG | sudo gpg --dearmor --yes -o /usr/share/keyrings/yandex-browser.gpg
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/yandex-browser.gpg] https://repo.yandex.ru/yandex-browser/deb stable main" \
      | sudo tee /etc/apt/sources.list.d/yandex-browser.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gsettings-desktop-schemas yandex-browser-stable
  fi
}

install_qq_linux() {
  if ! command -v qqbrowser >/dev/null 2>&1 && [[ ! -x /opt/tencent/qqbrowser/qqbrowser ]] && [[ ! -x /opt/qqbrowser/qqbrowser ]]; then
    local deb_url="${FP_QQ_LINUX_DEB_URL:-}"
    if [[ -z "$deb_url" ]]; then
      deb_url="$(python3 - <<'PY'
import re, urllib.request
fallback = "https://pcchannel.imtt.qq.com/channel/qqbrowser-browser-stable_21.0.0.100-1_amd64.deb"
try:
    html = urllib.request.urlopen("https://browser.qq.com/", timeout=15).read().decode("utf-8", "ignore")
    chunks = sorted(set(re.findall(r'https://[^"\'<>]+pc_home[^"\'<>]+\.js', html)))
    for c in chunks:
        js = urllib.request.urlopen(c, timeout=15).read().decode("utf-8", "ignore")
        m = re.search(r'https://[^"\'` ]+amd64\.deb', js)
        if m:
            print(m.group(0))
            raise SystemExit(0)
except Exception:
    pass
print(fallback)
PY
)"
    fi
    local deb_path="$WORK_DIR/qqbrowser.deb"
    curl -fsSL --connect-timeout 20 --max-time 180 --retry 2 -o "$deb_path" "$deb_url"
    sudo apt-get update -qq
    if ! dpkg -s libu2f-udev >/dev/null 2>&1 && ! apt-cache show libu2f-udev >/dev/null 2>&1; then
      # Ubuntu 26.04+ dropped libu2f-udev (udev ships FIDO/U2F rules natively),
      # but QQ Browser's .deb still declares Depends: libu2f-udev.
      local dummy_dir="$WORK_DIR/libu2f-udev-dummy"
      mkdir -p "$dummy_dir/DEBIAN"
      cat > "$dummy_dir/DEBIAN/control" <<'EOF'
Package: libu2f-udev
Version: 1.1.10-3.2+dummy1
Section: misc
Priority: optional
Architecture: all
Maintainer: fp-capture <noreply@example.test>
Description: Dummy transitional package for libu2f-udev on Ubuntu 26.04+
EOF
      dpkg-deb --build "$dummy_dir" "$WORK_DIR/libu2f-udev-dummy.deb" >/dev/null
      sudo dpkg -i "$WORK_DIR/libu2f-udev-dummy.deb"
    fi
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gsettings-desktop-schemas "$deb_path"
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
  brave-linux)
    BROWSER="brave"
    install_brave
    BROWSER_BIN="$(command -v brave-browser)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | grep -oE '[0-9]+(\.[0-9]+)+' | tail -n 1)"
    ;;
  vivaldi-linux)
    BROWSER="vivaldi"
    install_vivaldi
    BROWSER_BIN="$(command -v vivaldi-stable)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1)"
    ;;
  yandex-linux)
    BROWSER="yandex"
    install_yandex
    BROWSER_BIN="$(command -v yandex-browser-stable)"
    BROWSER_VERSION="$("$BROWSER_BIN" --version | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1)"
    ;;
  qq-linux)
    BROWSER="qq"
    install_qq_linux
    BROWSER_BIN="$(command -v qqbrowser 2>/dev/null || command -v qqbrowser-browser-stable 2>/dev/null || dpkg -L qqbrowser-browser-stable 2>/dev/null | grep -E '/bin/qqbrowser|/qqbrowser$' | head -n 1 || true)"
    if [[ -z "$BROWSER_BIN" || ! -x "$BROWSER_BIN" ]]; then
      echo "[$TARGET] Failed to locate QQ Browser binary after install" >&2
      dpkg -L qqbrowser-browser-stable 2>/dev/null | head -n 40 >&2 || true
      exit 1
    fi
    BROWSER_VERSION="$("$BROWSER_BIN" --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1 || dpkg-query -W -f='${Version}' qqbrowser-browser-stable 2>/dev/null || echo unknown)"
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
  elif [[ "$BROWSER" == "opera" || "$BROWSER" == "yandex" || "$BROWSER" == "qq" ]]; then
    if [[ "$i" -le 4 ]]; then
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
        "$URL" >"$WORK_DIR/${BROWSER}-${i}.log" 2>&1 || true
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
        "$URL" >"$WORK_DIR/${BROWSER}-${i}.log" 2>&1 || true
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
  if [[ -f "$WORK_DIR/${BROWSER}-1.log" ]]; then
    echo "[$TARGET] ${BROWSER} stderr (attempt 1):" >&2
    head -n 40 "$WORK_DIR/${BROWSER}-1.log" >&2 || true
  fi
  if [[ -f "$WORK_DIR/${BROWSER}-5.log" ]]; then
    echo "[$TARGET] ${BROWSER} stderr (attempt 5):" >&2
    head -n 40 "$WORK_DIR/${BROWSER}-5.log" >&2 || true
  fi
  exit 1
fi
SERVER_PID=""
echo "[$TARGET] Capture succeeded -> $OUT_DIR/canonical.json"
