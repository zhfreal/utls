# Browser TLS Fingerprint Snapshots

This directory stores canonical TLS `ClientHello` snapshots and Chromium Root Store Trust Anchor IDs captured by [`.github/workflows/capture-fingerprints.yml`](../.github/workflows/capture-fingerprints.yml) and [`cmd/fp-capture`](../cmd/fp-capture).

## Tracked Files vs. Workflow Artifacts

- **Committed here (`fingerprints/`)**:
  - `<target>.json` — Normalized, deterministic `CanonicalFingerprint` JSON per browser/platform target. Volatile per-connection fields (random bytes, ephemeral key shares, padding lengths, GREASE values, GREASE ECH payload length/AEAD, and shuffled extension positions) are normalized so `fingerprint_hash` only changes when a browser's real TLS behavior changes.
  - `chromium_root_store.json` — Sorted Trust Anchor IDs parsed from Chromium's `net/data/ssl/chrome_root_store/root_store.textproto`.
  - `SUMMARY.md` — Generated summary table across all tracked targets.
- **Uploaded as GitHub Actions artifacts (14–30 day retention)**:
  - `raw_bundle.json` (all captured samples and per-sample extension orders / raw hex)
  - `<target>_clienthello.hex` (complete TLS record hex of sample 0, compatible with `testdata/*_clienthello.hex`)
  - `<target>_clienthello.md` (human-readable breakdown)
  - `<target>_spec.go.txt` (starter `tls.ClientHelloSpec` Go snippet)
  - `chromium_trust_anchors.go.txt` (Go `[][]byte` helper matching `u_chrome155.go`)

## Running Locally

Parse an existing `.hex` fixture into canonical JSON, Markdown, and a starter `ClientHelloSpec` snippet:

```sh
go run ./cmd/fp-capture parse \
  -hex testdata/chrome155_clienthello.hex \
  -target chrome155 \
  -browser chrome \
  -browser-version 155.0.8059.40 \
  -out /tmp/chrome155.json \
  -md-out /tmp/chrome155.md \
  -go-out /tmp/chrome155_spec.go.txt
```

Fetch Chromium Root Store Trust Anchor IDs directly from Chromium Gitiles (or `-file path/to/root_store.textproto` offline):

```sh
go run ./cmd/fp-capture chromium-roots \
  -tag main \
  -out /tmp/chromium_root_store.json \
  -go-out /tmp/chromium_trust_anchors.go.txt
```

Run a local capture server for manual browser testing (requires `fp-capture.example.test` mapped to `127.0.0.1` in `/etc/hosts`):

```sh
go run ./cmd/fp-capture capture \
  -target manual-chrome \
  -browser chrome \
  -listen 127.0.0.1:8443 \
  -expected-sni fp-capture.example.test \
  -samples 5 \
  -artifact-dir /tmp/manual-capture
```

## Triggering via GitHub Actions

In GitHub **Actions → Capture Browser Fingerprints → Run workflow**:

- `targets`: `all` (default) or a comma-separated subset such as `chrome-linux,firefox-linux,safari-macos`
- `create_pr`: `true` (default) to automatically open/update a PR on `chore/update-browser-fingerprints` whenever canonical fingerprints or major browser versions change
- `force_update`: `true` to force refreshing canonical JSON files even when hashes match
