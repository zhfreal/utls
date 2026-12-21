// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func testHardeningRSACert(t *testing.T) gotls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

func testHardeningECDSACert(t *testing.T) gotls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

func runHardeningHandshake(t *testing.T, id ClientHelloID, customSpec *ClientHelloSpec, clientMin uint16, srvCfg *gotls.Config) (ConnectionState, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s := gotls.Server(c2, srvCfg)
		_ = s.SetDeadline(time.Now().Add(2 * time.Second))
		if err := s.Handshake(); err == nil {
			_, _ = s.Write([]byte("ok"))
		}
		_ = s.Close()
	}()

	u := UClient(c1, &Config{
		ServerName:         "example.com",
		InsecureSkipVerify: true,
		MinVersion:         clientMin,
	}, id)
	if customSpec != nil {
		if err := u.ApplyPreset(customSpec); err != nil {
			_ = c1.Close()
			<-done
			return ConnectionState{}, err
		}
	}
	_ = u.SetDeadline(time.Now().Add(2 * time.Second))
	err := u.Handshake()
	state := u.ConnectionState()
	_ = c1.Close()
	<-done
	return state, err
}

func TestSecurityHardening_MinVersionAndWeakCiphers(t *testing.T) {
	rsaCert := testHardeningRSACert(t)
	ecdsaCert := testHardeningECDSACert(t)

	allPresets := []struct {
		name string
		id   ClientHelloID
	}{
		{"Chrome_120", HelloChrome_120},
		{"Chrome_133", HelloChrome_133},
		{"Chrome_155", HelloChrome_155},
		{"Chrome_158", HelloChrome_158},
		{"Edge_155", HelloEdge_155},
		{"Edge_158", HelloEdge_158},
		{"Firefox_120", HelloFirefox_120},
		{"Firefox_157", HelloFirefox_157},
		{"Firefox_162", HelloFirefox_162},
		{"Safari_26_3", HelloSafari_26_3},
		{"Safari_27_2", HelloSafari_27_2},
		{"IOS_26_3", HelloIOS_26_3},
		{"IOS_26_5", HelloIOS_26_5},
		{"Android_15_OkHttp", HelloAndroid_15_OkHttp},
		{"360_Android_3_6", Hello360_Android_3_6},
		{"QQ_123", HelloQQ_123},
		{"Opera_142", HelloOpera_142},
		{"Opera_Android_104", HelloOpera_Android_104},
		{"Brave_159", HelloBrave_159},
		{"Vivaldi_8_3", HelloVivaldi_8_3},
		{"Yandex_26_11", HelloYandex_26_11},
		{"Yandex_Android_26_3", HelloYandex_Android_26_3},
		{"Samsung_31", HelloSamsung_31},
	}

	srvTLS12Strong := &gotls.Config{
		Certificates: []gotls.Certificate{ecdsaCert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   gotls.VersionTLS12,
		CipherSuites: []uint16{gotls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	srvTLS12_3DES := &gotls.Config{
		Certificates: []gotls.Certificate{rsaCert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   gotls.VersionTLS12,
		CipherSuites: []uint16{gotls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, gotls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
	}
	srvTLS12_RSACBC := &gotls.Config{
		Certificates: []gotls.Certificate{rsaCert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   gotls.VersionTLS12,
		CipherSuites: []uint16{gotls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	srvTLS13 := &gotls.Config{
		Certificates: []gotls.Certificate{ecdsaCert},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
	}

	for _, p := range allPresets {
		t.Run(p.name, func(t *testing.T) {
			// 1. Caller MinVersion=TLS1.3 must reject TLS 1.2 downgrade.
			if _, err := runHardeningHandshake(t, p.id, nil, VersionTLS13, srvTLS12Strong); err == nil {
				t.Fatalf("%s: expected TLS 1.2 downgrade to fail when MinVersion=VersionTLS13", p.name)
			}
			// 2. Weak 3DES must be rejected even with default MinVersion.
			if _, err := runHardeningHandshake(t, p.id, nil, 0, srvTLS12_3DES); err == nil {
				t.Fatalf("%s: expected TLS 1.2 3DES cipher to be rejected", p.name)
			}
			// 3. Static RSA key exchange must be rejected even with default MinVersion.
			if _, err := runHardeningHandshake(t, p.id, nil, 0, srvTLS12_RSACBC); err == nil {
				t.Fatalf("%s: expected TLS 1.2 static RSA cipher to be rejected", p.name)
			}
			// 4. Strong TLS 1.2 ECDHE-GCM and TLS 1.3 must succeed.
			if st, err := runHardeningHandshake(t, p.id, nil, 0, srvTLS12Strong); err != nil || st.Version != VersionTLS12 {
				t.Fatalf("%s: strong TLS 1.2 failed: state=%x err=%v", p.name, st.Version, err)
			}
			if st, err := runHardeningHandshake(t, p.id, nil, VersionTLS13, srvTLS13); err != nil || st.Version != VersionTLS13 {
				t.Fatalf("%s: TLS 1.3 failed: state=%x err=%v", p.name, st.Version, err)
			}
		})
	}

	// 5. Even a HelloCustom spec advertising TLS 1.0/1.1 + RC4 on the wire must not
	// negotiate TLS 1.0/1.1 or RC4.
	customLegacyWire := &ClientHelloSpec{
		CipherSuites: []uint16{
			TLS_AES_128_GCM_SHA256,
			TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			TLS_RSA_WITH_RC4_128_SHA,
			TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			TLS_RSA_WITH_AES_128_CBC_SHA,
		},
		CompressionMethods: []byte{0x00},
		Extensions: []TLSExtension{
			&SNIExtension{},
			&SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256}},
			&SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{
				ECDSAWithP256AndSHA256, PSSWithSHA256, PKCS1WithSHA256,
			}},
			&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{PskModeDHE}},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10}},
		},
	}

	srvTLS10 := &gotls.Config{
		Certificates: []gotls.Certificate{rsaCert},
		MinVersion:   gotls.VersionTLS10,
		MaxVersion:   gotls.VersionTLS10,
		CipherSuites: []uint16{gotls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	srvTLS11 := &gotls.Config{
		Certificates: []gotls.Certificate{rsaCert},
		MinVersion:   gotls.VersionTLS11,
		MaxVersion:   gotls.VersionTLS11,
		CipherSuites: []uint16{gotls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	srvRC4 := &gotls.Config{
		Certificates: []gotls.Certificate{rsaCert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   gotls.VersionTLS12,
		CipherSuites: []uint16{gotls.TLS_RSA_WITH_RC4_128_SHA},
	}
	if _, err := runHardeningHandshake(t, HelloCustom, customLegacyWire, 0, srvTLS10); err == nil {
		t.Fatal("HelloCustom unexpectedly allowed TLS 1.0 downgrade")
	}
	if _, err := runHardeningHandshake(t, HelloCustom, customLegacyWire, 0, srvTLS11); err == nil {
		t.Fatal("HelloCustom unexpectedly allowed TLS 1.1 downgrade")
	}
	if _, err := runHardeningHandshake(t, HelloCustom, customLegacyWire, 0, srvRC4); err == nil {
		t.Fatal("HelloCustom unexpectedly allowed RC4 cipher")
	}
}

func TestSecurityHardening_RemovedUnsafePresetsRejected(t *testing.T) {
	removed := []ClientHelloID{
		{Client: "Randomized", Version: "0"},
		{Client: "Randomized-ALPN", Version: "0"},
		{Client: "Randomized-NoALPN", Version: "0"},
		{Client: "Chrome", Version: "131"},
		{Client: "Firefox", Version: "148"},
		{Client: "Android", Version: "14"},
		{Client: "360Browser", Version: "122"},
		{Client: "360Browser", Version: "16.3"},
		{Client: "Opera", Version: "136"},
		{Client: "Brave", Version: "146"},
		{Client: "UCBrowser", Version: "15.4"},
	}
	for _, id := range removed {
		if _, err := UTLSIdToSpec(id); !errors.Is(err, ErrUnknownClientHelloID) {
			t.Errorf("UTLSIdToSpec(%s) = %v, want ErrUnknownClientHelloID", id.Str(), err)
		}
	}
}

func TestSecurityHardening_SetTLSVersConflict(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{
		ServerName: "example.com",
		MinVersion: VersionTLS13,
	}, HelloCustom)
	if err := uconn.SetTLSVers(VersionTLS12, VersionTLS12, nil); err == nil {
		t.Fatal("SetTLSVers(TLS1.2, TLS1.2) with MinVersion=TLS1.3 unexpectedly succeeded")
	}
	if uconn.config.MinVersion != VersionTLS13 || uconn.config.MaxVersion != 0 {
		t.Fatalf("SetTLSVers mutated config on error: min=0x%X max=0x%X", uconn.config.MinVersion, uconn.config.MaxVersion)
	}
}
