// Copyright 2026 uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"testing"
)

// TestNewOnlineFingerprintPresets verifies that all newly integrated client presets
// build valid ClientHello messages and populate appropriate cryptographic fields.
func TestNewOnlineFingerprintPresets(t *testing.T) {
	testCases := []struct {
		name       string
		id         ClientHelloID
		wantTLS13  bool
		wantAlpn   bool
		wantGrease bool
	}{
		{"Chrome_158", HelloChrome_158, true, true, true},
		{"Chrome_Auto", HelloChrome_Auto, true, true, true},
		{"Edge_158", HelloEdge_158, true, true, true},
		{"Edge_Auto", HelloEdge_Auto, true, true, true},
		{"Firefox_162", HelloFirefox_162, true, true, false},
		{"Firefox_Auto", HelloFirefox_Auto, true, true, false},
		{"Safari_27_2", HelloSafari_27_2, true, true, true},
		{"Safari_Auto", HelloSafari_Auto, true, true, true},
		{"IOS_26_5", HelloIOS_26_5, true, true, true},
		{"IOS_Auto", HelloIOS_Auto, true, true, true},
		{"Android_15_OkHttp", HelloAndroid_15_OkHttp, true, true, false},
		{"Android_Auto", HelloAndroid_Auto, true, true, false},
		{"Brave_159", HelloBrave_159, true, true, true},
		{"Brave_Auto", HelloBrave_Auto, true, true, true},
		{"Vivaldi_8_3", HelloVivaldi_8_3, true, true, true},
		{"Vivaldi_Auto", HelloVivaldi_Auto, true, true, true},
		{"Yandex_26_11", HelloYandex_26_11, true, true, true},
		{"Yandex_Android_26_3", HelloYandex_Android_26_3, true, true, true},
		{"Yandex_Auto", HelloYandex_Auto, true, true, true},
		{"Samsung_31", HelloSamsung_31, true, true, true},
		{"Samsung_Auto", HelloSamsung_Auto, true, true, true},
		{"Opera_142", HelloOpera_142, true, true, true},
		{"Opera_Android_104", HelloOpera_Android_104, true, true, true},
		{"Opera_Auto", HelloOpera_Auto, true, true, true},
		{"360_Android_3_6", Hello360_Android_3_6, true, true, true},
		{"360_Auto", Hello360_Auto, true, true, true},
		{"QQ_123", HelloQQ_123, true, true, true},
		{"QQ_Auto", HelloQQ_Auto, true, true, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, tc.id)
			if err := uconn.BuildHandshakeState(); err != nil {
				t.Fatalf("failed to build handshake state for %s: %v", tc.name, err)
			}
			hello := uconn.HandshakeState.Hello
			if hello == nil {
				t.Fatalf("hello is nil for %s", tc.name)
			}
			if len(hello.CipherSuites) == 0 {
				t.Fatalf("empty cipher suites for %s", tc.name)
			}

			// Check ALPN
			hasAlpn := len(hello.AlpnProtocols) > 0
			if hasAlpn != tc.wantAlpn {
				t.Errorf("%s ALPN presence = %v, want %v", tc.name, hasAlpn, tc.wantAlpn)
			}

			// Check TLS 1.3 SupportedVersions
			hasTLS13 := false
			for _, v := range hello.SupportedVersions {
				if v == VersionTLS13 {
					hasTLS13 = true
					break
				}
			}
			if hasTLS13 != tc.wantTLS13 {
				t.Errorf("%s TLS 1.3 presence = %v, want %v", tc.name, hasTLS13, tc.wantTLS13)
			}

			// Check GREASE
			if tc.wantGrease {
				hasGreaseCipher := false
				for _, c := range hello.CipherSuites {
					if isGREASEUint16(c) {
						hasGreaseCipher = true
						break
					}
				}
				if !hasGreaseCipher {
					t.Errorf("%s expected GREASE cipher suite but found none", tc.name)
				}
			}
		})
	}
}

// TestMultiKeyShareCycling verifies that when multiple key shares are offered,
// key agreement succeeds regardless of whether the server selects the primary or secondary curve.
func TestMultiKeyShareCycling(t *testing.T) {
	spec := ClientHelloSpec{
		TLSVersMin:   VersionTLS12,
		TLSVersMax:   VersionTLS13,
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
		Extensions: []TLSExtension{
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256}},
			&KeyShareExtension{KeyShares: []KeyShare{
				{Group: X25519},
				{Group: CurveP256},
			}},
		},
	}

	uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset failed: %v", err)
	}

	state13 := uconn.HandshakeState.State13
	if state13.KeyShareKeys == nil || state13.KeyShareKeys.Keys == nil {
		t.Fatal("KeyShareKeys.Keys map was not initialized")
	}

	// Verify both keys exist in the map
	x25519Key, hasX25519 := state13.KeyShareKeys.Keys[X25519]
	p256Key, hasP256 := state13.KeyShareKeys.Keys[CurveP256]
	if !hasX25519 || x25519Key == nil {
		t.Fatal("X25519 private key missing from keys map")
	}
	if !hasP256 || p256Key == nil {
		t.Fatal("CurveP256 private key missing from keys map")
	}

	// Test 1: Key exchange with primary group (X25519)
	keX25519, err := keyExchangeForCurveID(X25519)
	if err != nil {
		t.Fatal(err)
	}
	serverX25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sharedX25519, err := keX25519.clientSharedSecret(state13.KeyShareKeys.ToPrivate(), serverX25519Key.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("clientSharedSecret failed for X25519: %v", err)
	}
	expectedX25519, err := serverX25519Key.ECDH(x25519Key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(sharedX25519) != string(expectedX25519) {
		t.Fatal("X25519 shared secret mismatch")
	}

	// Test 2: Key exchange with secondary group (CurveP256)
	keP256, err := keyExchangeForCurveID(CurveP256)
	if err != nil {
		t.Fatal(err)
	}
	serverP256Key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sharedP256, err := keP256.clientSharedSecret(state13.KeyShareKeys.ToPrivate(), serverP256Key.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("clientSharedSecret failed for secondary CurveP256: %v", err)
	}
	expectedP256, err := serverP256Key.ECDH(p256Key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(sharedP256) != string(expectedP256) {
		t.Fatal("CurveP256 shared secret mismatch")
	}
}

func TestEdge158OmitsTrustAnchors(t *testing.T) {
	hasTrustAnchors := func(exts []TLSExtension) bool {
		for _, ext := range exts {
			if _, ok := ext.(*TrustAnchorsExtension); ok {
				return true
			}
		}
		return false
	}

	for _, id := range []ClientHelloID{
		HelloEdge_Auto, HelloEdge_158, HelloEdge_155,
		HelloOpera_Android_104,
		HelloBrave_Auto, HelloBrave_159,
		HelloYandex_Android_26_3,
		HelloSamsung_Auto, HelloSamsung_31,
		Hello360_Auto, Hello360_Android_3_6, HelloQQ_Auto, HelloQQ_123,
	} {
		uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, id)
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState(%s): %v", id.Str(), err)
		}
		if hasTrustAnchors(uconn.Extensions) {
			t.Fatalf("%s unexpectedly includes TrustAnchorsExtension", id.Str())
		}
	}

	for _, id := range []ClientHelloID{
		HelloChrome_155, HelloChrome_158, HelloChrome_Auto,
		HelloOpera_142, HelloOpera_Auto,
		HelloVivaldi_8_3, HelloVivaldi_Auto,
		HelloYandex_26_11, HelloYandex_Auto,
	} {
		uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, id)
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState(%s): %v", id.Str(), err)
		}
		var ta *TrustAnchorsExtension
		for _, ext := range uconn.Extensions {
			if e, ok := ext.(*TrustAnchorsExtension); ok {
				ta = e
				break
			}
		}
		if ta == nil {
			t.Fatalf("%s should include TrustAnchorsExtension", id.Str())
		}
		if len(ta.TrustAnchorIDs) != 28 {
			t.Fatalf("%s TrustAnchorIDs len = %d, want 28", id.Str(), len(ta.TrustAnchorIDs))
		}
	}
}

func TestRemovedLegacyPresetsRejected(t *testing.T) {
	removed := []ClientHelloID{
		{helloChrome, "58"},
		{helloChrome, "70"},
		{helloChrome, "102"},
		{helloChrome, "106"},
		{helloChrome, "100_PSK"},
		{helloChrome, "115_PQ"},
		{helloChrome, "120_PQ"},
		{helloChrome, "131"},
		{helloFirefox, "55"},
		{helloFirefox, "105"},
		{helloFirefox, "148"},
		{helloIOS, "14"},
		{helloAndroid, "11"},
		{helloAndroid, "14"},
		{helloEdge, "85"},
		{helloEdge, "106"},
		{helloSafari, "16.0"},
		{hello360, "7.5"},
		{hello360, "11.0"},
		{hello360, "122"},
		{hello360, "16.3"},
		{helloQQ, "11.1"},
		{helloOpera, "89"},
		{helloOpera, "90"},
		{helloOpera, "91"},
		{helloOpera, "136"},
		{helloBrave, "146"},
		{"UCBrowser", "15.4"},
		{"Randomized", "0"},
		{"Randomized-ALPN", "0"},
		{"Randomized-NoALPN", "0"},
	}
	for _, id := range removed {
		if _, err := UTLSIdToSpec(id); err == nil {
			t.Errorf("expected removed preset %s to be rejected by UTLSIdToSpec", id.Str())
		}
	}
}
