# Codebase Change Statement: utls

**Current Codebase:** `zhfreal/utls` (`main-patched`)  
**Original Upstream Baseline:** `MetaCubeX/utls` (Branch `v1.9.0-mod-meta`, Commit `89a07ad380e263f7c3b406a3f7beb2a70dea263c`, Tag: `v1.9.0-alpha.1`)  
**Repository Location:** `./utls-mine` (symlinked to `/home/robin/Source/clash/clash.meta/utls-mine`)  
**Minimum Go Version:** Go 1.24 (`go 1.24.0` in `go.mod`; CI verified across Go 1.24–1.27)  
**Status:** Production-Ready, Race-Verified (`go test -race ./...` passing 100%)

---

## 1. Executive Summary

This document specifies the complete architectural, cryptographic, performance, and memory-safety delta between the current codebase (`zhfreal/utls @ main-patched`) and the original upstream baseline (`MetaCubeX/utls @ v1.9.0-mod-meta`, commit `89a07ad380e263f7c3b406a3f7beb2a70dea263c`, tag `v1.9.0-alpha.1`).

The modifications against the original upstream codebase are organized into two principal categories:
1. **Type 1: New Features & Cryptographic Extensions**: Curated modern TLS 1.3-capable browser ClientHello fingerprint parrots (Chrome 120/133/155/158, Edge 155/158, Firefox 120/157/162, Opera 142/Android 104, Safari 26.3/27.2, iOS 26.3/26.5, Brave 159, Vivaldi 8.3, Yandex 26.11/Android 26.3, Samsung Internet 31, Android 15 OkHttp, 360 Browser Android 3.6, QQ Browser 123) with legacy pre-2023/pre-TLS 1.3, beta PSK/KyberDraft00, randomized, synthetic, incomplete, and TLS 1.0/1.1-advertising parrots removed, automated multi-platform TLS ClientHello capture & canonicalization tooling (`cmd/fp-capture`, `scripts/fp-capture`, `fingerprints/`), TLS Trust Anchors extension (`0xca34`), end-to-end post-quantum ML-DSA (`MLDSA44`, `MLDSA65`, `MLDSA87`) certificate signature verification and SPKI public key recovery, multi-hybrid key share routing (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519MLKEM768`), and REALITY server wildcard SNI & ML-DSA-65 certificate signing.
2. **Type 2: Bug Fixes, Security Hardening, Concurrency, Memory Leak & Resource Usage Remediations**: `UConn.SetTLSVers` minimum version floor (`>= max(callerMinVersion, VersionTLS12)`) and `pickCipherSuite` weak-cipher rejection (RC4, 3DES, CBC-SHA256, non-PFS static RSA) on `UConn` handshakes, removal of `EnableWeakCiphers()`, deep `RealityConfig.Clone()` preventing concurrent map read/write crashes, `realityListener` shutdown panic and socket leak elimination, capacity-preserving `realityS2CBufPool` and `realityServerBufPool` pooling, automatic reclamation of `c.hand` and `c.rawInput` (`bytes.Buffer`) across `UConn` and `RealityServer` handshakes and fallbacks, compressed certificate stream truncation/trailing-data validation, RFC 9460 ECH unknown-version skip compliance, thread-safe PRNG mutex synchronization, `Roller.Dial` socket leak cleanup, and zero-allocation hot-path optimizations.

---

## 2. New Features

### 2.1 Modern Browser Fingerprint Parrots & Capture Tooling (`u_common.go`, `u_parrots.go`, `u_chrome155.go`, `cmd/fp-capture`, `scripts/fp-capture`, `fingerprints/`)
* **Curated Modern Browser & Mobile Profiles**:
  - Exported modern TLS 1.3-capable browser and mobile parrots: `HelloChrome_120`/`133`/`155`/`158` (`HelloChrome_Auto`), `HelloEdge_155`/`158` (`HelloEdge_Auto`, matching desktop and Android), `HelloFirefox_120`/`157`/`162` (`HelloFirefox_Auto`, matching desktop and Android with 240-byte GREASE ECH payload and hybrid/classical keyshare reuse), `HelloOpera_142` (`HelloOpera_Auto`), `HelloOpera_Android_104`, `HelloSafari_26_3`/`27_2` (`HelloSafari_Auto`), `HelloIOS_26_3`/`26_5` (`HelloIOS_Auto`), `HelloBrave_159` (`HelloBrave_Auto`, matching desktop and Android), `HelloVivaldi_8_3` (`HelloVivaldi_Auto`, matching desktop and Android), `HelloYandex_26_11` (`HelloYandex_Auto`), `HelloYandex_Android_26_3`, `HelloSamsung_31` (`HelloSamsung_Auto`), `HelloAndroid_15_OkHttp` (`HelloAndroid_Auto`, matching real Android 15 Conscrypt + OkHttp with `renegotiation_info`), `Hello360_Android_3_6` (`Hello360_Auto`, matching 360 Android 3.6 PQ/ALPS_new), and `HelloQQ_123` (`HelloQQ_Auto`, matching QQ Browser Linux Chromium 123 and Android X5 kernel).
  - Removed unsafe, synthetic, incomplete, and obsolete parrots (`HelloRandomized`/`HelloRandomizedALPN`/`HelloRandomizedNoALPN` plus `Weights`/`DefaultWeights`, `HelloChrome_58`..`106_Shuffle`, `HelloChrome_100_PSK`..`120_PQ`, `HelloChrome_131`, `HelloFirefox_55`..`105`, `HelloFirefox_148`, `HelloIOS_11_1`..`14`, `HelloAndroid_11_OkHttp`/`14_OkHttp`, `HelloEdge_85`/`106`, `HelloSafari_16_0`, `Hello360_7_5`/`11_0`/`122`/`16_3`, `HelloQQ_11_1`, `HelloOpera_89`..`91`/`136`, `HelloBrave_146`, `HelloUC_15_4`), removed `EnableWeakCiphers()`, and updated `NewRoller()` to cycle across `HelloChrome_Auto`, `HelloEdge_Auto`, `HelloFirefox_Auto`, `HelloSafari_Auto`, and `HelloIOS_Auto`, keeping legacy OpenSSL replay and JSON test truth specs unexported in `u_legacy_replay_specs_test.go`.
* **Automated Fingerprint Capture & Canonicalization (`cmd/fp-capture`, `scripts/fp-capture`, `fingerprints/`)**:
  - Added the `fp-capture` CLI (`capture`, `parse`, `chromium-roots`, `merge`) and platform capture scripts for Linux desktop, Windows desktop, macOS Safari, iOS Safari Simulator, and Android (emulator, real Conscrypt/OkHttp DEX probe, and physical ADB device via `adb reverse`), producing 21 canonicalized JSON profiles (`fingerprints/*.json`), `fingerprints/chromium_root_store.json`, `fingerprints/SUMMARY.md`, and verified raw ClientHello fixtures in `testdata/`.
* **GREASE Signature Algorithm & Hybrid KeyShare Support**:
  - Extended GREASE seed generation (`ssl_grease_ech_config_id`, `ssl_grease_signature_algorithm`, `ssl_grease_seed_count`) so `SignatureAlgorithmsExtension` replaces `GREASE_PLACEHOLDER` entries with deterministic BoringSSL GREASE values while keeping the exported `GetBoringGREASEValue` signature backward-compatible.
  - Added hybrid post-quantum curve support for `SecP256r1MLKEM768` (P-256 + ML-KEM-768) and `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024) alongside `X25519MLKEM768` and `X25519Kyber768Draft00` in `classicalCurveForHybrid` and `UConn.ApplyPreset`.

### 2.2 TLS Trust Anchors Extension (`0xca34`) (`u_trust_anchors.go`, `u_common.go`, `u_tls_extensions.go`, `dicttls/exttype_values.go`)
* **Draft Trust Anchor IDs Extension (`TrustAnchorsExtension`)**:
  - Implemented `TrustAnchorsExtension` (`utlsExtensionTrustAnchors = 0xca34`) with wire serialization (`Read`/`Write`), JSON unmarshaling, non-aliasing slice copying, and strict RFC length validation (each TrustAnchorID in `1..255` bytes, total extension payload `<= 65535` bytes).
  - Wired `chrome155TrustAnchorIDs()` (`u_chrome155.go`, 28 sorted Chrome Root Store IDs matching Chromium Root Store major 43) into `HelloChrome_155`, `HelloChrome_158`, `HelloOpera_142`, `HelloVivaldi_8_3`, and `HelloYandex_26_11`, while `HelloEdge_155`, `HelloEdge_158`, `HelloOpera_Android_104`, `HelloBrave_159`, `HelloYandex_Android_26_3`, `HelloSamsung_31`, `Hello360_Android_3_6`, and `HelloQQ_123` omit the extension.

### 2.3 Post-Quantum ML-DSA Signature Verification (`mldsa.go`, `mldsa_circl.go`, `auth.go`, `cache.go`, `common.go`, `handshake_client_tls13.go`)
* **Direct SPKI Public Key Recovery (`mldsa_circl.go`, `cache.go`)**:
  - Added `parseCertificate(der []byte)` in `mldsa_circl.go` and wired it into `certCache.newCert` (`cache.go`). When `x509.ParseCertificate` returns a certificate with a nil `PublicKey`, `parseCertificate` inspects `RawSubjectPublicKeyInfo` via `circlpki.UnmarshalPKIXPublicKey` to recover `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` public keys.
* **TLS 1.3 CertificateVerify Validation (`auth.go`, `handshake_client_tls13.go`)**:
  - Added `MLDSA44` (`0x0904`), `MLDSA65` (`0x0905`), and `MLDSA87` (`0x0906`) signature schemes with `directSigning` (no pre-hash) and `verifyMLDSAHandshakeSignature` in `auth.go` and `handshake_client_tls13.go`.

### 2.4 Multi-Hybrid KeyShare Private Key Routing (`key_schedule.go`, `u_public.go`, `u_parrots.go`)
* **Per-Group ECDHE & ML-KEM Key Maps**:
  - Extended `keySharePrivateKeys` and `KeySharePrivateKeys` with `keys`/`Keys map[CurveID]*ecdh.PrivateKey` and `mlkemKeys`/`MlkemKeys map[CurveID]mlkem.Decapsulator`.
  - Updated `ecdhKeyExchange.clientSharedSecretChooseEcdhe` and `hybridKeyExchange.clientSharedSecret` to resolve private keys by the server-selected `CurveID` before falling back to single-key fields, allowing ClientHellos advertising multiple classical and hybrid key shares simultaneously to complete handshakes for any server-selected group.

### 2.5 Embedded REALITY Wildcard SNI, ML-DSA-65 Signing & Tunable Timeouts (`reality.go`, `patch_reality_server.go`)
* **Wildcard ServerName Matching**:
  - Added `matchRealityServerName` supporting exact match, single-label suffix fast-path (`*.example.com`), general wildcard regex matching cached in `realityWildcardRegexCache` (`sync.Map`) keyed directly by raw `pattern` string (zero allocations on cache hit), and catch-all `"*"` (while rejecting empty SNI `""`).
* **Lazy ML-DSA-65 Server Certificate Template & Private Key Cache**:
  - Added `realityServerCertMldsa65` (`patch_reality_server.go`) lazily initialized via `onceValues` and `loadOrParseRealityMldsa65PrivateKey` (`reality.go`) caching parsed `*mldsa65.PrivateKey` instances in `realityMldsa65KeyCache` (`sync.Map`) keyed by stack-allocated `[32]byte` SHA-256 digests (`sha256.Sum256(raw)`).
* **Tunable Timeouts & Named Protocol Constants**:
  - Added `HandshakeTimeout` and `FallbackReadDeadline` to `RealityConfig` and defined named constants in `reality.go` and `u_roller.go` (`realityIndexServerHello`..`realityIndexNewSessionTicket`, `realityChangeCipherSpecRecordLen`, `realityChangeCipherSpecPayloadByte`, `realityEncryptedExtensionsMinLen`, `realityAuthKeyHKDFSaltLen`, `realityAuthKeyLen`, `realitySessionIDLen`, `realityClientTimeOffset`, `realityClientShortIDOffset`, `realityX25519KeyLen`, `realityMldsa65CertSignatureOffset`, `realityDefaultHandshakeTimeout`, `realityFallbackReadDeadline`, `realityClientVerLen`, `realityShortIDLen`, `realityProbeBufLen`, `realityRecordVerStart`/`End`, `realityRecordLenStart`/`End`, `RollerMinTcpDialTimeoutSecs`..`RollerRandomTlsHandshakeSpanSecs`).

---

## 3. Bug Fixes, Memory Leak & Resource Usage Remediations

### 3.1 Handshake Buffer Reclamation & Scratch Buffer Pooling (`reality.go`, `u_conn.go`)
* **Reclamation of `c.hand` and `c.rawInput` (`bytes.Buffer`) Across `UConn` and `RealityServer` (`reality.go`, `u_conn.go`)**:
  - Upstream `Conn` retained `c.hand` (which grows to 4–16 KiB to buffer the peer's Certificate chain or ClientHello) and `c.rawInput` for the entire lifetime of every TLS connection, and `RealityServer` retained `hs.c.hand` and `hs.c.rawInput` across long-lived fallback `io.Copy` sessions.
  - Added `(*Conn).releaseHandshakeBuffers(force bool)` in `reality.go` and wired it into `(*UConn).handshakeContext`, `(*UConn).Read`, and `RealityServer`:
    - On successful client (`UConn`) or server (`RealityServer`) handshake completion, empty `c.hand` and `c.rawInput` buffers are reset to `bytes.Buffer{}` so established connections do not pin multi-kilobyte handshake buffers while idle.
    - In `(*UConn).Read`, `c.hand` is reset to `bytes.Buffer{}` after consuming post-handshake messages (such as `NewSessionTicket`).
    - In `RealityServer`, when falling back (`hs.c.conn != conn`) or when the handshake fails, `hs.c.releaseHandshakeBuffers(true)` immediately frees `c.hand`, `c.rawInput`, and `c.out.handshakeBuf` before entering fallback `io.Copy` or closing `conn`; `(*UConn).handshakeContext` also calls `c.releaseHandshakeBuffers(true)` whenever `c.handshakeErr != nil`.
* **16 KiB Target Scratch & Server-to-Client Buffer Pools (`reality.go`)**:
  - Pooled the 16 KiB `buf` (`realityServerBufPool`) and 16 KiB `s2cSaved` (`realityS2CBufPool`) buffers in `RealityServer`, eliminating 32 KiB of heap allocations per incoming connection.
  - Kept the pooled `s2cBufPtr` slice header unmodified (`s2cSaved := (*s2cBufPtr)[:0]` with `defer realityS2CBufPool.Put(s2cBufPtr)`) so reslicing `s2cSaved = s2cSaved[handshakeLen:]` during record consumption never shrinks the pooled buffer's capacity or escapes a slice header to the heap.
* **Dedicated `handshakeBuf` & Safe Target Drain (`reality.go`)**:
  - Allocated a dedicated `make([]byte, 0, handshakeLen)` slice for `hs.c.out.handshakeBuf` instead of aliasing `buf[:0]`, and passed `remaining := handshakeLen - len(s2cSaved)` by value to the drain goroutine using `io.CopyN(io.Discard, target, int64(remaining))` and a stack `probeBuf [1]byte`.
* **Stack-Allocated SessionID Buffers, Fast-Filter & Fallback Restoration (`reality.go`)**:
  - Added `len(hs.clientHello.sessionId) == realitySessionIDLen` (32 bytes) pre-check before X25519 ECDH, HKDF, and AES-GCM.
  - Replaced heap-allocated `make([]byte, 32)` buffers with stack-allocated `var ciphertext, plainText [realitySessionIDLen]byte` and restored `copy(hs.clientHello.sessionId, ciphertext[:])` unconditionally after `aead.Open` so `hs.clientHello.original` is never left zeroed on fallback connections.

### 3.2 REALITY Deep Config Cloning, Listener Shutdown Safety & Handshake Deadlines (`reality.go`)
* **Deep Configuration Cloning (`RealityConfig.Clone`)**:
  - Deep-cloned `ServerNames`, `ShortIds`, `PrivateKey`, `MinClientVer`, `MaxClientVer`, `Mldsa65Verify`, and `Mldsa65Key` under `a.Config.mutex.RLock()`, preventing `concurrent map read and map write` crashes.
* **Listener Panic & Socket Leak Elimination (`realityListener`)**:
  - Replaced `close(l.conns)` on accept error with a `done chan struct{}` closed via `closeOnce sync.Once`, a listener-scoped `ctx` / `cancel`, and `errMu sync.Mutex`.
  - Handshake workers select on `case l.conns <- tlsConn:` vs `case <-l.done: _ = tlsConn.Close()`, recover panics by closing `tlsConn` or raw `conn`, and `Close()` drains any buffered connections from `l.conns`.
* **Handshake Deadlines, Context Watchdog & Symmetrical Fallback Teardown**:
  - Propagated caller `ctx` into `hs.ctx`, `readClientHello(ctx)`, and a `context.AfterFunc` watchdog closing `target` and `conn` on cancellation.
  - Applied `HandshakeTimeout` (default `10s`) to `conn` and `target` during the handshake and `FallbackReadDeadline` (default `5s`) after `CloseWrite()` in both fallback directions (`underlying -> target` and `target -> underlying`) so half-open sockets cannot leak goroutines.
* **TLS 1.3 Cryptographic Bounds, Nil Safety & Semantic Version Alignment**:
  - Added nil, length, and error checks on `RealityConfig.Clone()`, `newRateLimitedConn`, `RealityServer` (`conn`, `config`, `config.DialContext`), `hs.suite`, `aes.NewCipher`/`cipher.NewGCM`, `peerData`, `hs.hello.serverShare.data`, `generateECDHEKey`, `NewPublicKey`, `key.ECDH`, `mlkem.NewEncapsulationKey768`, and `signedCert` ML-DSA-65 signature offset, and replaced `append(ciphertext, ...)` with two direct `copy()` calls.
  - Aligned `realityValue(vals ...byte)` to fixed major/minor/patch bit positions `(vals[i] << ((2 - i) * 8))` and checked `len(MinClientVer) == 0` / `len(MaxClientVer) == 0`.

### 3.3 TLS Downgrade Prevention, Weak-Cipher Rejection, Compressed Certificate Validation & ECH RFC 9460 Compliance (`u_conn.go`, `handshake_client.go`, `u_handshake_client.go`, `ech.go`)
* **Strict Version Floor & Weak TLS 1.2 Cipher Rejection on `UConn` (`u_conn.go`, `handshake_client.go`)**:
  - Hardened `(*UConn).SetTLSVers` so negotiated `uconn.config.MinVersion` is never lowered below `max(callerMinVersion, VersionTLS12)`, `uconn.config.MaxVersion` is never raised above a caller-configured `MaxVersion`, and conflicting bounds where `effectiveMin > effectiveMax` return an explicit error without mutating `uconn`, while leaving wire `SupportedVersionsExtension` bytes untouched for parrot fidelity.
  - Hardened `(*clientHandshakeState).pickCipherSuite` so `UConn` handshakes (when `Config.CipherSuites == nil`) reject `disabledCipherSuites` (RC4, CBC-SHA256), `tdesCiphers` (3DES / Sweet32), and `rsaKexCiphers` (non-PFS static RSA) with `alertHandshakeFailure` even when parroted on the wire.
* **Strict Certificate Decompression Stream Verification (`u_handshake_client.go`)**:
  - Replaced single `decompressed.Read(rawMsg[4:])` in `decompressCert` with `io.ReadFull(decompressed, rawMsg[4:])`, verified that reading one additional byte (`var extra [1]byte`) returns `0, io.EOF` (detecting excess decompressed output or deferred decoder errors), and verified `compressed.Len() == 0` (rejecting trailing bytes after the compressed stream).
* **RFC 9460 Unknown-Version ECH Config Skip & Zero-Copy ECH Parsing (`ech.go`)**:
  - Fixed `Conn.processECHClientHello` so `skip == true` from `parseECHConfig` (unknown ECH version) skips the key rather than aborting with `alertInternalError`.
  - Removed the intermediate `make([]byte, len(ext))` copy in `parseECHExt` and replaced `bytes.Replace` with `bytes.Clone` + `clear()` and a `len(hello) < 4` bounds guard in `decryptECHPayload`.

### 3.4 Thread-Safe PRNG, `Roller.Dial` Leak Fix, QUIC Guards & Hot-Path Allocations (`u_prng.go`, `u_roller.go`, `u_quic.go`, `quic.go`, `u_conn.go`, `jls.go`, `tls.go`)
* **PRNG Mutex Synchronization & Overflow-Safe Range/Coin Helpers (`u_prng.go`, `u_roller.go`)**:
  - Added `randMutex sync.Mutex` to `prng` protecting `Intn`, `Int63n`, `Perm`, and `Roller.Dial`'s `Shuffle`; added `NaN`/`<=0`/`>=1` fast paths in `FlipWeightedCoin` and `uint64` span arithmetic preventing signed overflow in `prng.Range`.
* **Socket Cleanup & Guards on `Roller.Dial` (`u_roller.go`)**:
  - Guarded `Roller.Dial` against nil `r`, empty `r.HelloIDs`, and non-positive `r.TlsHandshakeTimeout`, added `_ = client.Close()` when `client.Handshake()` fails in `Roller.Dial`, and copied `client.ClientHelloID` by value into `c.WorkingHelloID`.
* **QUIC / UQUIC Session Cache, Close Cleanup & Transport Parameter Guards (`u_quic.go`, `quic.go`, `u_tls_extensions.go`)**:
  - Guarded `SendSessionTicket` and `StoreSession` against `SessionTicketsDisabled` and nil `ClientSessionCache`, added nil guards and buffer clearing (`events`/`readbuf`) in `UQUICConn.Close`, and propagated `q.conn.quic.transportParams` into `QUICTransportParametersExtension.marshalResult` when `TransportParameters` is empty.
* **Hot-Path Allocation Reductions, Bounds & Nil Guards (`u_conn.go`, `jls.go`, `tls.go`, `u_trust_anchors.go`)**:
  - Reused a single dynamically sized `scratch` slice across `UConn.extensionsList()` (clearing headers and guarding `n >= 2`), released handshake buffers on error in `UConn.handshakeContext`, guarded `c.conn.Close()` against nil in `UConn.handshakeContext`, propagated `computeAndUpdateOuterECHExtension` errors in `MarshalClientHello`, bounded `jlsBuildFakeRandom` to 64 attempts with nil-RNG check and `clear(b)` in `jls.go`, cached `totalLen` in `TrustAnchorsExtension.Read`, and converted `timeoutError` methods to pointer receivers `(*timeoutError)` in `tls.go`.

---

## 4. File Modification & Addition Matrix

| File Path | Status | Change Category | Description of Delta Relative to Upstream Baseline (`89a07ad3`) |
| :--- | :--- | :--- | :--- |
| `u_chrome155.go` / `u_chrome155_test.go` | **Added** | **Features & Testing** | Chrome 155 Trust Anchor IDs and captured wire-format / ML-DSA tests. |
| `u_firefox157_test.go` / `u_parrots_new_test.go` / `u_fingerprints_2026_test.go` / `u_security_hardening_test.go` / `u_legacy_replay_specs_test.go` | **Added** | **Testing** | Unit tests, 21-target wire-format parity tests (`testdata/*_clienthello.hex`), live TLS downgrade and weak-cipher rejection tests, removed-preset rejection checks, and unexported legacy OpenSSL/JSON replay specs. |
| `cmd/fp-capture/` / `scripts/fp-capture/` / `fingerprints/` / `.github/workflows/capture-fingerprints.yml` | **Added** | **Features & Tooling** | Automated multi-platform TLS ClientHello capture CLI, Linux/Windows/macOS/Android capture scripts, 21-target canonical JSON fingerprint database, Chrome Root Store extractor, and capture CI workflow. |
| `u_trust_anchors.go` / `u_trust_anchors_test.go` | **Added** | **Features & Testing** | `TrustAnchorsExtension` (`0xca34`) implementation, cached `totalLen`, bounds validation, and tests. |
| `dicttls/exttype_values.go` | **Modified** | **Features** | Registered `ExtType_trust_anchors` (`0xca34`). |
| `u_common.go` / `u_parrots.go` | **Modified** | **Features & Security** | Curated modern browser presets (Chrome 120/133/155/158, Edge 155/158, Firefox 120/157/162, Opera 142/Android 104, Safari 26.3/27.2, iOS 26.3/26.5, Brave 159, Vivaldi 8.3, Yandex 26.11/Android 26.3, Samsung 31, Android 15 OkHttp, 360 Android 3.6, QQ 123), removal of unsafe/randomized/synthetic/stale presets and `EnableWeakCiphers()`, hybrid PQ curves (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), stack GREASE seed buffer, and per-curve key map population. |
| `handshake_client.go` | **Modified** | **Security** | Rejects `disabledCipherSuites` (RC4/CBC-SHA256), `tdesCiphers` (3DES), and `rsaKexCiphers` (static RSA) on `UConn` TLS 1.2 handshakes when `Config.CipherSuites == nil`. |
| `mldsa.go` / `mldsa_circl.go` / `mldsa_test.go` | **Added** | **Features & Testing** | CIRCL-based `ML-DSA-44/65/87` signature verification, SPKI public key recovery, and tests. |
| `auth.go` / `cache.go` / `common.go` / `handshake_client_tls13.go` | **Modified** | **Features** | Wired `signatureMLDSA` and `parseCertificate` into TLS 1.3 certificate verification. |
| `key_schedule.go` / `u_public.go` | **Modified** | **Features** | Per-curve `keys` and `mlkemKeys` maps on `keySharePrivateKeys` / `KeySharePrivateKeys`. |
| `reality.go` / `patch_reality_server.go` / `reality_test.go` | **Modified / Added** | **Features, Memory & Concurrency** | Wildcard SNI, `realityMldsa65KeyCache`, deep `RealityConfig.Clone()` (with nil check), `newRateLimitedConn`/`hs.suite`/`RealityServer` nil & cipher/GCM error checks, `realityListener` shutdown safety, `realityServerBufPool` and capacity-preserving `realityS2CBufPool` (16 KiB), `releaseHandshakeBuffers` freeing `c.hand`/`c.rawInput`, stack `[32]byte` buffers, handshake/fallback deadlines, and unit tests. |
| `u_conn.go` | **Modified** | **Security, Memory & Bugfix** | `SetTLSVers` caller `MinVersion`/`MaxVersion` enforcement (`>= VersionTLS12` floor), `releaseHandshakeBuffers(false)` on handshake completion, `releaseHandshakeBuffers(true)` on error, `c.hand` reclamation in `Read`, reusable `scratch` buffer with `clear`/`n >= 2` guard in `extensionsList()`, ECH error propagation, and nil `c.conn` guard in `handshakeContext`. |
| `u_handshake_client.go` | **Modified** | **Security / Bugfix** | `io.ReadFull`, excess decompressed byte check, and trailing compressed data check in `decompressCert`. |
| `ech.go` / `ech_test.go` | **Modified** | **Bugfix & Perf** | RFC 9460 unknown-version ECH config skip fix, zero-copy `parseECHExt`, single-allocation `decryptECHPayload`. |
| `u_prng.go` / `u_roller.go` | **Modified** | **Concurrency & Leak Fix** | `randMutex` protecting `math/rand.Rand`, `FlipWeightedCoin` `NaN`/`<=0`/`>=1` fast paths, `uint64` span in `Range`, `Roller.Dial` nil/empty/timeout guards, `_ = client.Close()` on failed handshake, value-copied `WorkingHelloID`, and named timeout constants. |
| `u_quic.go` / `quic.go` / `u_tls_extensions.go` | **Modified** | **Bugfix** | Nil `ClientSessionCache` and `SessionTicketsDisabled` guards, `UQUICConn.Close` nil guards & buffer clearing, QUIC transport parameter propagation, and GREASE seed bounds check. |
| `jls.go` / `tls.go` / `handshake_test.go` | **Modified** | **Perf & Quality** | 64-attempt/nil-RNG bound and `clear(b)` in `jlsBuildFakeRandom`, stack buffers and hash reuse in `jls.go`, pointer receiver on `timeoutError` in `tls.go`, and race fix in `handshake_test.go`. |
| `go.mod` / `go.sum` / `README.md` / `.github/workflows/go.yml` | **Modified** | **Toolchain & CI** | Raised minimum Go toolchain to `go 1.24.0` (from `go 1.20`), added `github.com/cloudflare/circl v1.6.4`, upgraded `golang.org/x/crypto v0.45.0` & `golang.org/x/sys v0.38.0`, updated `README.md` minimum Go version to Go 1.24, and updated `go.yml` CI matrix to Go `1.24`–`1.27`. |
