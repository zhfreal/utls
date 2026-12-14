// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

type fp2026WireHello struct {
	Version            uint16
	RandomLength       int
	SessionIDLength    int
	CipherSuites       []uint16
	CompressionMethods []byte
	Extensions         map[uint16][]string
}

func fp2026LoadFixture(t *testing.T, path string) []byte {
	t.Helper()
	rawHex, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(rawHex)))
	if err != nil {
		t.Fatalf("decode hex fixture %s: %v", path, err)
	}
	return raw
}

func fp2026NormalizeExtension(t *testing.T, id uint16, body []byte, firefoxECH bool) string {
	t.Helper()
	r := chrome155Reader{t, body, fmt.Sprintf("extension %#04x", id)}
	var value string
	switch id {
	case 10, 13: // supported_groups, signature_algorithms
		value = fmt.Sprint(chrome155Uint16s(t, r.vector(2)))
	case 43: // supported_versions
		value = fmt.Sprint(chrome155Uint16s(t, r.vector(1)))
	case 51: // key_share
		shares := chrome155Reader{t, r.vector(2), "key_share entries"}
		var entries []string
		for len(shares.b) > 0 {
			group := uint16(shares.number(2))
			key := shares.vector(2)
			entry := fmt.Sprintf("%04x/%d", chrome155NormalizeGREASE(group), len(key))
			if isGREASEUint16(group) {
				entry += "/" + hex.EncodeToString(key)
			}
			entries = append(entries, entry)
		}
		value = strings.Join(entries, ",")
	case 0xfe0d: // GREASE encrypted_client_hello
		outer, kdf, aead := r.number(1), r.number(2), r.number(2)
		r.take(1) // randomized config_id
		enc, payload := r.vector(2), r.vector(2)
		if outer != 0 {
			t.Fatalf("unexpected GREASE ECH outer=%d", outer)
		}
		if len(enc) != 32 {
			t.Fatalf("unexpected GREASE ECH enc len=%d, want 32", len(enc))
		}
		if firefoxECH {
			if kdf != 0x0001 || (aead != 0x0001 && aead != 0x0003) {
				t.Fatalf("unexpected Firefox GREASE ECH suite: kdf=%#04x aead=%#04x", kdf, aead)
			}
			if len(payload) != 240 {
				t.Fatalf("unexpected Firefox GREASE ECH payload len=%d, want 240", len(payload))
			}
			value = "0/kdf=1/aead=1|3/enc=32/payload=240"
		} else {
			if kdf != 0x0001 || aead != 0x0001 {
				t.Fatalf("unexpected Chromium GREASE ECH suite: kdf=%#04x aead=%#04x", kdf, aead)
			}
			if !slices.Contains([]int{144, 176, 208, 240}, len(payload)) {
				t.Fatalf("unexpected Chromium GREASE ECH payload len=%d", len(payload))
			}
			value = "0/kdf=1/aead=1/enc=32/payload=144,176,208,240"
		}
	case 0x0015: // padding: verify all-zero bytes (exact length depends on random ECH payload len)
		for _, b := range body {
			if b != 0 {
				t.Fatalf("non-zero byte %#02x in padding extension", b)
			}
		}
		value = "zeros"
		r.take(len(r.b))
	case 0xca34: // trust_anchors
		ids := chrome155Reader{t, r.vector(2), "trust anchor IDs"}
		for len(ids.b) > 0 {
			if len(ids.vector(1)) == 0 {
				t.Fatal("empty trust anchor ID in fixture")
			}
		}
		value = hex.EncodeToString(body)
	default:
		value = hex.EncodeToString(r.take(len(r.b)))
	}
	r.end()
	return value
}

func fp2026ParseWire(t *testing.T, data []byte, firefoxECH bool) (fp2026WireHello, []uint16, map[uint16][]byte) {
	t.Helper()
	r := chrome155Reader{t, data, "ClientHello"}
	if len(data) > 0 && data[0] == byte(recordTypeHandshake) {
		if r.number(1) != int(recordTypeHandshake) || r.number(2) != int(VersionTLS10) {
			t.Fatal("unexpected ClientHello TLS record header")
		}
		r = chrome155Reader{t, r.vector(2), "ClientHello record"}
	}
	if r.number(1) != int(typeClientHello) {
		t.Fatal("handshake message is not a ClientHello")
	}
	hello := chrome155Reader{t, r.vector(3), "ClientHello body"}
	r.end()

	out := fp2026WireHello{
		Version:            uint16(hello.number(2)),
		RandomLength:       len(hello.take(32)),
		SessionIDLength:    len(hello.vector(1)),
		CipherSuites:       chrome155Uint16s(t, hello.vector(2)),
		CompressionMethods: slices.Clone(hello.vector(1)),
		Extensions:         make(map[uint16][]string),
	}

	rawExts := make(map[uint16][]byte)
	var order []uint16
	exts := chrome155Reader{t, hello.vector(2), "extensions"}
	hello.end()
	for len(exts.b) > 0 {
		id := chrome155NormalizeGREASE(uint16(exts.number(2)))
		body := exts.vector(2)
		order = append(order, id)
		out.Extensions[id] = append(out.Extensions[id], fp2026NormalizeExtension(t, id, body, firefoxECH))
		if id != GREASE_PLACEHOLDER {
			rawExts[id] = slices.Clone(body)
		}
	}
	for id := range out.Extensions {
		sort.Strings(out.Extensions[id])
	}
	return out, order, rawExts
}

func fp2026ServerName(t *testing.T, exts map[uint16][]byte) string {
	t.Helper()
	body, ok := exts[0]
	if !ok {
		t.Fatal("fixture missing SNI extension")
	}
	r := chrome155Reader{t, body, "server_name"}
	list := chrome155Reader{t, r.vector(2), "server_name_list"}
	r.end()
	if list.number(1) != 0 {
		t.Fatal("SNI entry is not host_name")
	}
	name := string(list.vector(2))
	list.end()
	return name
}

func TestCapturedFingerprints2026Parity(t *testing.T) {
	cases := []struct {
		name         string
		fixture      string
		id           ClientHelloID
		shuffled     bool
		firefoxECH   bool
		trustAnchors bool
	}{
		{
			name:         "chrome-linux-158",
			fixture:      "testdata/chrome158_linux_clienthello.hex",
			id:           HelloChrome_158,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "chrome-android-158",
			fixture:      "testdata/chrome158_android_clienthello.hex",
			id:           HelloChrome_158,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "edge-linux-158",
			fixture:      "testdata/edge158_linux_clienthello.hex",
			id:           HelloEdge_158,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "edge-android-158",
			fixture:      "testdata/edge158_android_clienthello.hex",
			id:           HelloEdge_158,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "firefox-linux-162",
			fixture:      "testdata/firefox162_linux_clienthello.hex",
			id:           HelloFirefox_162,
			shuffled:     false,
			firefoxECH:   true,
			trustAnchors: false,
		},
		{
			name:         "firefox-android-162",
			fixture:      "testdata/firefox162_android_clienthello.hex",
			id:           HelloFirefox_162,
			shuffled:     false,
			firefoxECH:   true,
			trustAnchors: false,
		},
		{
			name:         "opera-linux-142",
			fixture:      "testdata/opera142_linux_clienthello.hex",
			id:           HelloOpera_142,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "opera-android-104",
			fixture:      "testdata/opera104_android_clienthello.hex",
			id:           HelloOpera_Android_104,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "safari-macos-27.2",
			fixture:      "testdata/safari27_2_macos_clienthello.hex",
			id:           HelloSafari_27_2,
			shuffled:     false,
			trustAnchors: false,
		},
		{
			name:         "ios-safari-26.5",
			fixture:      "testdata/ios26_5_safari_clienthello.hex",
			id:           HelloIOS_26_5,
			shuffled:     false,
			trustAnchors: false,
		},
		{
			name:         "brave-linux-159",
			fixture:      "testdata/brave159_linux_clienthello.hex",
			id:           HelloBrave_159,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "brave-android-159",
			fixture:      "testdata/brave159_android_clienthello.hex",
			id:           HelloBrave_159,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "vivaldi-linux-8.3",
			fixture:      "testdata/vivaldi8_3_linux_clienthello.hex",
			id:           HelloVivaldi_8_3,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "vivaldi-android-8.3",
			fixture:      "testdata/vivaldi8_3_android_clienthello.hex",
			id:           HelloVivaldi_8_3,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "yandex-linux-26.11",
			fixture:      "testdata/yandex26_11_linux_clienthello.hex",
			id:           HelloYandex_26_11,
			shuffled:     true,
			trustAnchors: true,
		},
		{
			name:         "yandex-android-26.3",
			fixture:      "testdata/yandex26_3_android_clienthello.hex",
			id:           HelloYandex_Android_26_3,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "samsung-android-31",
			fixture:      "testdata/samsung31_android_clienthello.hex",
			id:           HelloSamsung_31,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "360-windows-16.3",
			fixture:      "testdata/360_16_3_windows_clienthello.hex",
			id:           Hello360_16_3,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "360-android-3.6",
			fixture:      "testdata/360_3_6_android_clienthello.hex",
			id:           Hello360_Android_3_6,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "qq-linux-123",
			fixture:      "testdata/qq123_linux_clienthello.hex",
			id:           HelloQQ_123,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "qq-android-20.8",
			fixture:      "testdata/qq20_8_android_clienthello.hex",
			id:           HelloQQ_123,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "uc-android-15.4",
			fixture:      "testdata/uc15_4_android_clienthello.hex",
			id:           HelloUC_15_4,
			shuffled:     true,
			trustAnchors: false,
		},
		{
			name:         "android15-okhttp",
			fixture:      "testdata/android15_okhttp_clienthello.hex",
			id:           HelloAndroid_15_OkHttp,
			shuffled:     false,
			trustAnchors: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := fp2026LoadFixture(t, tc.fixture)

			// 1. Strict Fingerprinter must parse the real browser capture without blunt mimicry.
			fpSpec, err := (&Fingerprinter{AllowBluntMimicry: false}).FingerprintClientHello(fixture)
			if err != nil {
				t.Fatalf("strict Fingerprinter failed on %s: %v", tc.fixture, err)
			}

			want, wantOrder, wantRaw := fp2026ParseWire(t, fixture, tc.firefoxECH)
			sni := fp2026ServerName(t, wantRaw)

			// 2. Round-trip the fingerprinted spec through UClient(HelloCustom).
			rtClient := UClient(&net.TCPConn{}, &Config{ServerName: sni}, HelloCustom)
			if err := rtClient.ApplyPreset(fpSpec); err != nil {
				t.Fatalf("ApplyPreset(fingerprinted %s): %v", tc.name, err)
			}
			if err := rtClient.BuildHandshakeState(); err != nil {
				t.Fatalf("BuildHandshakeState(fingerprinted %s): %v", tc.name, err)
			}
			rtGot, rtOrder, _ := fp2026ParseWire(t, rtClient.HandshakeState.Hello.Raw, tc.firefoxECH)
			if !reflect.DeepEqual(rtGot, want) {
				t.Errorf("Fingerprinter round-trip differs from capture %s:\n got: %+v\nwant: %+v", tc.name, rtGot, want)
			}
			if !reflect.DeepEqual(rtOrder, wantOrder) {
				t.Errorf("Fingerprinter round-trip extension order differs:\n got: %x\nwant: %x", rtOrder, wantOrder)
			}

			// 3. Built-in uTLS preset must match the real browser capture on the wire.
			presetClient := UClient(&net.TCPConn{}, &Config{ServerName: sni}, tc.id)
			if err := presetClient.BuildHandshakeState(); err != nil {
				t.Fatalf("BuildHandshakeState(%s): %v", tc.id.Str(), err)
			}
			got, gotOrder, gotRaw := fp2026ParseWire(t, presetClient.HandshakeState.Hello.Raw, tc.firefoxECH)
			// For shuffled Chromium presets with BoringGREASEECH + BoringPaddingStyle (e.g. qq-linux-123),
			// padding (0x0015) is emitted only when the random GREASE ECH payload keeps the ClientHello under 512 bytes.
			if tc.shuffled {
				delete(want.Extensions, 0x0015)
				delete(got.Extensions, 0x0015)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("preset %s differs from capture %s:\n got: %+v\nwant: %+v", tc.id.Str(), tc.name, got, want)
			}
			if !tc.shuffled && !reflect.DeepEqual(gotOrder, wantOrder) {
				t.Errorf("preset %s fixed extension order differs from capture %s:\n got: %x\nwant: %x", tc.id.Str(), tc.name, gotOrder, wantOrder)
			}
			_, hasTA := gotRaw[0xca34]
			if hasTA != tc.trustAnchors {
				t.Errorf("preset %s trust_anchors presence = %v, want %v", tc.id.Str(), hasTA, tc.trustAnchors)
			}
		})
	}
}
