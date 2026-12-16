package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tls "github.com/metacubex/utls"
)

func loadFixtureHex(t *testing.T, relPath string) []byte {
	t.Helper()
	raw, err := decodeHexFile(relPath)
	if err != nil {
		t.Fatalf("load fixture %s: %v", relPath, err)
	}
	return raw
}

func findExt(exts []ParsedExtension, id uint16) *ParsedExtension {
	for i := range exts {
		if exts[i].ID == id {
			return &exts[i]
		}
	}
	return nil
}

func hasNamedID(items []NamedUint16, id uint16) bool {
	for _, it := range items {
		if it.ID == id {
			return true
		}
	}
	return false
}

func TestParseRepoFixtures(t *testing.T) {
	t.Run("Chrome155", func(t *testing.T) {
		raw := loadFixtureHex(t, filepath.Join("..", "..", "testdata", "chrome155_clienthello.hex"))
		sample, err := ParseRawClientHello(raw)
		if err != nil {
			t.Fatalf("ParseRawClientHello: %v", err)
		}
		if !strings.HasPrefix(sample.JA4, "t13d") {
			t.Fatalf("unexpected Chrome155 JA4: %q", sample.JA4)
		}
		status := CheckUTLSParse(raw)
		if !status.StrictOK {
			t.Fatalf("expected uTLS strict parse OK, got error: %s", status.StrictError)
		}

		groupsExt := findExt(sample.Extensions, extSupportedGroups)
		if groupsExt == nil || !hasNamedID(groupsExt.SupportedGroups, 0x11ec) {
			t.Fatalf("Chrome155 missing X25519MLKEM768 (0x11ec) in supported_groups")
		}

		ksExt := findExt(sample.Extensions, extKeyShare)
		if ksExt == nil {
			t.Fatalf("Chrome155 missing key_share")
		}
		hasMLKEMShare := false
		for _, ks := range ksExt.KeyShares {
			if ks.GroupID == 0x11ec {
				hasMLKEMShare = true
			}
		}
		if !hasMLKEMShare {
			t.Fatalf("Chrome155 missing X25519MLKEM768 key_share")
		}

		sigExt := findExt(sample.Extensions, extSignatureAlgorithms)
		if sigExt == nil || !hasNamedID(sigExt.SignatureAlgorithms, 0x0904) ||
			!hasNamedID(sigExt.SignatureAlgorithms, 0x0905) || !hasNamedID(sigExt.SignatureAlgorithms, 0x0906) {
			t.Fatalf("Chrome155 missing MLDSA44/65/87 signature schemes")
		}

		if alpsNew := findExt(sample.Extensions, extApplicationSettingsNew); alpsNew == nil {
			t.Fatalf("Chrome155 missing application_settings_new (17613)")
		}
		if ech := findExt(sample.Extensions, extEncryptedClientHello); ech == nil || ech.ECH == nil {
			t.Fatalf("Chrome155 missing encrypted_client_hello")
		}
		ta := findExt(sample.Extensions, extTrustAnchors)
		if ta == nil || len(ta.TrustAnchorIDs) != 28 {
			got := 0
			if ta != nil {
				got = len(ta.TrustAnchorIDs)
			}
			t.Fatalf("Chrome155 expected 28 trust anchor IDs, got %d", got)
		}
	})

	t.Run("Firefox157", func(t *testing.T) {
		raw := loadFixtureHex(t, filepath.Join("..", "..", "testdata", "firefox157_clienthello.hex"))
		sample, err := ParseRawClientHello(raw)
		if err != nil {
			t.Fatalf("ParseRawClientHello: %v", err)
		}
		if !strings.HasPrefix(sample.JA4, "t13") {
			t.Fatalf("unexpected Firefox157 JA4: %q", sample.JA4)
		}
		status := CheckUTLSParse(raw)
		if !status.StrictOK {
			t.Fatalf("expected uTLS strict parse OK, got error: %s", status.StrictError)
		}
		if len(sample.CipherSuites) != 15 {
			t.Fatalf("expected 15 cipher suites, got %d", len(sample.CipherSuites))
		}
		groupsExt := findExt(sample.Extensions, extSupportedGroups)
		if groupsExt == nil || len(groupsExt.SupportedGroups) != 5 {
			t.Fatalf("expected 5 supported groups in Firefox157")
		}
		ksExt := findExt(sample.Extensions, extKeyShare)
		if ksExt == nil || len(ksExt.KeyShares) != 3 {
			t.Fatalf("expected 3 key shares in Firefox157")
		}
		ccExt := findExt(sample.Extensions, extCompressCertificate)
		if ccExt == nil || len(ccExt.CertCompression) != 3 {
			t.Fatalf("expected 3 cert compression algos in Firefox157")
		}
		if findExt(sample.Extensions, extRecordSizeLimit) == nil {
			t.Fatalf("expected record_size_limit in Firefox157")
		}
		if findExt(sample.Extensions, extDelegatedCredentials) == nil {
			t.Fatalf("expected delegated_credentials in Firefox157")
		}
		if findExt(sample.Extensions, extEncryptedClientHello) == nil {
			t.Fatalf("expected encrypted_client_hello in Firefox157")
		}
	})

	t.Run("Opera142", func(t *testing.T) {
		raw := loadFixtureHex(t, filepath.Join("..", "..", "testdata", "opera142_linux_clienthello.hex"))
		sample, err := ParseRawClientHello(raw)
		if err != nil {
			t.Fatalf("ParseRawClientHello: %v", err)
		}
		if !strings.HasPrefix(sample.JA4, "t13d") {
			t.Fatalf("unexpected Opera142 JA4: %q", sample.JA4)
		}
		ta := findExt(sample.Extensions, extTrustAnchors)
		if ta == nil || len(ta.TrustAnchorIDs) != 28 {
			got := 0
			if ta != nil {
				got = len(ta.TrustAnchorIDs)
			}
			t.Fatalf("Opera142 expected 28 trust anchor IDs, got %d", got)
		}
	})
}

func synthesizeClientHello(t *testing.T, id tls.ClientHelloID, sni string) []byte {
	t.Helper()
	client := tls.UClient(&net.TCPConn{}, &tls.Config{ServerName: sni}, id)
	if err := client.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState(%s): %v", id.Str(), err)
	}
	hs := client.HandshakeState.Hello.Raw
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	copy(rec[5:], hs)
	return rec
}

func TestMultiSampleShuffleAndHashStability(t *testing.T) {
	runAggregation := func(id tls.ClientHelloID, target string, count int) *CanonicalFingerprint {
		raws := make([][]byte, count)
		parsed := make([]*ParsedSample, count)
		for i := 0; i < count; i++ {
			raws[i] = synthesizeClientHello(t, id, "fp-capture.example.test")
			p, err := ParseRawClientHello(raws[i])
			if err != nil {
				t.Fatalf("ParseRawClientHello: %v", err)
			}
			parsed[i] = p
		}
		fp, _, err := AggregateSamples(CaptureMeta{Target: target, Browser: target}, parsed, raws, "2026-12-02T00:00:00Z")
		if err != nil {
			t.Fatalf("AggregateSamples: %v", err)
		}
		return fp
	}

	chromeA := runAggregation(tls.HelloChrome_Auto, "chrome-test", 8)
	chromeB := runAggregation(tls.HelloChrome_Auto, "chrome-test", 8)
	if !chromeA.ExtensionOrderShuffled {
		t.Fatalf("expected HelloChrome_Auto to be detected as shuffled")
	}
	if chromeA.FingerprintHash != chromeB.FingerprintHash {
		t.Fatalf("Chrome FingerprintHash unstable across runs: %s vs %s", chromeA.FingerprintHash, chromeB.FingerprintHash)
	}
	if chromeA.JA4 != chromeB.JA4 {
		t.Fatalf("Chrome JA4 unstable across runs: %s vs %s", chromeA.JA4, chromeB.JA4)
	}

	ffA := runAggregation(tls.HelloFirefox_Auto, "firefox-test", 5)
	ffB := runAggregation(tls.HelloFirefox_Auto, "firefox-test", 5)
	if ffA.ExtensionOrderShuffled {
		t.Fatalf("expected HelloFirefox_Auto to keep deterministic extension order")
	}
	if ffA.FingerprintHash != ffB.FingerprintHash {
		t.Fatalf("Firefox FingerprintHash unstable across runs: %s vs %s", ffA.FingerprintHash, ffB.FingerprintHash)
	}
}

func TestLocalCaptureServerEndToEnd(t *testing.T) {
	readyFile := filepath.Join(t.TempDir(), "ready.addr")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	type serverResult struct {
		samples [][]byte
		err     error
	}
	done := make(chan serverResult, 1)
	go func() {
		samples, err := RunCaptureServer(ctx, CaptureServerConfig{
			ListenAddr:    "127.0.0.1:0",
			ReadyFile:     readyFile,
			ExpectedSNI:   "fp-capture.example.test",
			TargetSamples: 3,
			Timeout:       10 * time.Second,
		})
		done <- serverResult{samples: samples, err: err}
	}()

	var addr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(readyFile); err == nil {
			addr = strings.TrimSpace(string(data))
			if addr != "" {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if addr == "" {
		t.Fatalf("ready file %s was not populated", readyFile)
	}

	dialWithSNI := func(sni string) {
		rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer rawConn.Close()
		uconn := tls.UClient(rawConn, &tls.Config{ServerName: sni, InsecureSkipVerify: true}, tls.HelloChrome_Auto)
		_ = uconn.Handshake()
	}

	// Send one non-matching SNI first to verify filtering.
	dialWithSNI("wrong-host.example.test")
	for i := 0; i < 3; i++ {
		dialWithSNI("fp-capture.example.test")
	}

	res := <-done
	if res.err != nil {
		t.Fatalf("RunCaptureServer error: %v", res.err)
	}
	if len(res.samples) != 3 {
		t.Fatalf("expected 3 captured samples, got %d", len(res.samples))
	}
	for i, raw := range res.samples {
		p, err := ParseRawClientHello(raw)
		if err != nil {
			t.Fatalf("sample %d parse failed: %v", i, err)
		}
		if p.SNIHost != "fp-capture.example.test" {
			t.Fatalf("sample %d unexpected SNI %q", i, p.SNIHost)
		}
	}
}

func TestParseRootStoreTextproto(t *testing.T) {
	sampleTextproto := `
# Root store metadata
version_major: 42

trust_anchors {
  sha256_hex: "0000"
  # Comment with fake trust_anchor_id: "\xff"
  trust_anchor_id: "\xd6\x79\x09\x05"
}

trust_anchors {
  trust_anchor_id: "\x82\xdf\x13"
    "\x02\x01"
}

trust_anchors {
  # Octal + duplicate of 0x82df130201
  trust_anchor_id: "\202\337\023\002\001"
}
`
	store, err := ParseRootStoreTextproto(sampleTextproto)
	if err != nil {
		t.Fatalf("ParseRootStoreTextproto: %v", err)
	}
	if store.VersionMajor != 42 {
		t.Fatalf("expected version_major 42, got %d", store.VersionMajor)
	}
	if store.TrustAnchorCount != 2 {
		t.Fatalf("expected 2 deduplicated IDs, got %d (%v)", store.TrustAnchorCount, store.TrustAnchorIDs)
	}
	if store.TrustAnchorIDs[0] != "82df130201" || store.TrustAnchorIDs[1] != "d6790905" {
		t.Fatalf("unexpected sorted IDs: %v", store.TrustAnchorIDs)
	}

	snippet := FormatTrustAnchorGoSnippet("testTrustAnchorIDs", store)
	if !strings.Contains(snippet, "{0x82, 0xdf, 0x13, 0x02, 0x01}") ||
		!strings.Contains(snippet, "{0xd6, 0x79, 0x09, 0x05}") {
		t.Fatalf("unexpected Go snippet output:\n%s", snippet)
	}
}

func TestMergePolicy(t *testing.T) {
	baseDir := t.TempDir()
	inputDir := filepath.Join(baseDir, "in")
	fpDir := filepath.Join(baseDir, "fingerprints")

	rawChrome := loadFixtureHex(t, filepath.Join("..", "..", "testdata", "chrome155_clienthello.hex"))
	parsedChrome, err := ParseRawClientHello(rawChrome)
	if err != nil {
		t.Fatalf("ParseRawClientHello: %v", err)
	}
	fp1, _, err := AggregateSamples(CaptureMeta{
		Target:         "chrome-linux",
		Browser:        "chrome",
		BrowserVersion: "155.0.8059.40",
		OS:             "linux",
		Arch:           "amd64",
	}, []*ParsedSample{parsedChrome}, [][]byte{rawChrome}, "2026-12-02T00:00:00Z")
	if err != nil {
		t.Fatalf("AggregateSamples: %v", err)
	}

	writeIncoming := func(fp *CanonicalFingerprint) {
		if err := writeJSONFile(filepath.Join(inputDir, fp.Meta.Target, "canonical.json"), fp); err != nil {
			t.Fatalf("write incoming: %v", err)
		}
	}

	// 1. New target -> changed=true
	writeIncoming(fp1)
	res1, err := mergeFingerprints(inputDir, fpDir, false)
	if err != nil {
		t.Fatalf("merge 1: %v", err)
	}
	if !res1.Changed || res1.ChangedCount != 1 {
		t.Fatalf("expected changed=true count=1, got changed=%v count=%d", res1.Changed, res1.ChangedCount)
	}

	// 2. Identical hash + minor version bump -> changed=false, file preserved
	fpMinor := *fp1
	fpMinor.Meta.BrowserVersion = "155.0.8059.99"
	writeIncoming(&fpMinor)
	res2, err := mergeFingerprints(inputDir, fpDir, false)
	if err != nil {
		t.Fatalf("merge 2: %v", err)
	}
	if res2.Changed || res2.ChangedCount != 0 {
		t.Fatalf("expected changed=false on minor version bump, got changed=%v count=%d", res2.Changed, res2.ChangedCount)
	}
	diskData, err := os.ReadFile(filepath.Join(fpDir, "chrome-linux.json"))
	if err != nil {
		t.Fatalf("read disk fp: %v", err)
	}
	var diskFP CanonicalFingerprint
	if err := json.Unmarshal(diskData, &diskFP); err != nil {
		t.Fatalf("unmarshal disk fp: %v", err)
	}
	if diskFP.Meta.BrowserVersion != "155.0.8059.40" {
		t.Fatalf("minor bump should not have overwritten version on disk, got %s", diskFP.Meta.BrowserVersion)
	}

	// 3. Identical hash + major version bump -> changed=true
	fpMajor := *fp1
	fpMajor.Meta.BrowserVersion = "156.0.0.1"
	writeIncoming(&fpMajor)
	res3, err := mergeFingerprints(inputDir, fpDir, false)
	if err != nil {
		t.Fatalf("merge 3: %v", err)
	}
	if !res3.Changed || res3.ChangedCount != 1 {
		t.Fatalf("expected changed=true on major version bump, got changed=%v count=%d", res3.Changed, res3.ChangedCount)
	}

	// 4. Changed hash -> changed=true
	fpDiffHash := fpMajor
	fpDiffHash.FingerprintHash = hex.EncodeToString([]byte("different-hash-value-00000000000"))
	writeIncoming(&fpDiffHash)
	res4, err := mergeFingerprints(inputDir, fpDir, false)
	if err != nil {
		t.Fatalf("merge 4: %v", err)
	}
	if !res4.Changed || res4.ChangedCount != 1 {
		t.Fatalf("expected changed=true on fingerprint hash change")
	}

	// 5. Same hash + force=true -> changed=true
	res5, err := mergeFingerprints(inputDir, fpDir, true)
	if err != nil {
		t.Fatalf("merge 5: %v", err)
	}
	if !res5.Changed || res5.ChangedCount != 1 {
		t.Fatalf("expected changed=true on force=true")
	}
}
