package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	tls "github.com/metacubex/utls"
	"github.com/metacubex/utls/dicttls"
	"golang.org/x/crypto/cryptobyte"
)

const (
	extServerName              uint16 = 0
	extStatusRequest           uint16 = 5
	extSupportedGroups         uint16 = 10
	extECPointFormats          uint16 = 11
	extSignatureAlgorithms     uint16 = 13
	extALPN                    uint16 = 16
	extPadding                 uint16 = 21
	extCompressCertificate     uint16 = 27
	extRecordSizeLimit         uint16 = 28
	extDelegatedCredentials    uint16 = 34
	extSessionTicket           uint16 = 35
	extPreSharedKey            uint16 = 41
	extSupportedVersions       uint16 = 43
	extPSKKeyExchangeModes     uint16 = 45
	extSignatureAlgorithmsCert uint16 = 50
	extKeyShare                uint16 = 51
	extApplicationSettings     uint16 = 17513
	extApplicationSettingsNew  uint16 = 17613
	extTrustAnchors            uint16 = 0xca34
	extEncryptedClientHello    uint16 = 0xfe0d
	extRenegotiationInfo       uint16 = 65281
	greasePlaceholder          uint16 = tls.GREASE_PLACEHOLDER
)

type CaptureMeta struct {
	Target         string `json:"target"`
	Browser        string `json:"browser"`
	BrowserVersion string `json:"browser_version,omitempty"`
	OS             string `json:"os,omitempty"`
	Arch           string `json:"arch,omitempty"`
	Transport      string `json:"transport,omitempty"`
}

type NamedUint16 struct {
	ID       uint16 `json:"id"`
	IDHex    string `json:"id_hex"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease,omitempty"`
}

type ParsedKeyShare struct {
	Group        string `json:"group"`
	GroupID      uint16 `json:"group_id"`
	GroupHex     string `json:"group_hex"`
	KeyLen       int    `json:"key_len"`
	IsGREASE     bool   `json:"is_grease,omitempty"`
	GREASEKeyHex string `json:"grease_key_hex,omitempty"`
}

type ParsedECH struct {
	ClientHelloType uint8  `json:"client_hello_type"`
	KDFID           uint16 `json:"kdf_id"`
	AEADID          uint16 `json:"aead_id"`
	EncKeyLen       int    `json:"enc_key_len"`
	PayloadLen      int    `json:"payload_len,omitempty"`
}

type ParsedExtension struct {
	ID                   uint16           `json:"id"`
	IDHex                string           `json:"id_hex"`
	Name                 string           `json:"name"`
	IsGREASE             bool             `json:"is_grease,omitempty"`
	RawLen               int              `json:"raw_len"`
	GREASEBodyHex        string           `json:"grease_body_hex,omitempty"`
	SNIPresent           bool             `json:"sni_present,omitempty"`
	SNIHost              string           `json:"sni_host,omitempty"`
	SupportedGroups      []NamedUint16    `json:"supported_groups,omitempty"`
	ECPointFormats       []uint8          `json:"ec_point_formats,omitempty"`
	SignatureAlgorithms  []NamedUint16    `json:"signature_algorithms,omitempty"`
	ALPN                 []string         `json:"alpn,omitempty"`
	ALPS                 []string         `json:"alps,omitempty"`
	CertCompression      []NamedUint16    `json:"cert_compression,omitempty"`
	RecordSizeLimit      *uint16          `json:"record_size_limit,omitempty"`
	SupportedVersions    []NamedUint16    `json:"supported_versions,omitempty"`
	PSKModes             []uint8          `json:"psk_modes,omitempty"`
	KeyShares            []ParsedKeyShare `json:"key_shares,omitempty"`
	ECH                  *ParsedECH       `json:"ech,omitempty"`
	TrustAnchorIDs       []string         `json:"trust_anchor_ids,omitempty"`
	RenegotiationInfoHex string           `json:"renegotiation_info_hex,omitempty"`
	StatusRequestHex     string           `json:"status_request_hex,omitempty"`
	RawHex               string           `json:"raw_hex,omitempty"`
}

type ParsedSample struct {
	RecordVersion      NamedUint16       `json:"record_version"`
	HandshakeVersion   NamedUint16       `json:"handshake_version"`
	RandomLen          int               `json:"random_len"`
	SessionIDLen       int               `json:"session_id_len"`
	CipherSuites       []NamedUint16     `json:"cipher_suites"`
	CompressionMethods []uint8           `json:"compression_methods"`
	Extensions         []ParsedExtension `json:"extensions"`
	RecordLen          int               `json:"record_len"`
	HandshakeLen       int               `json:"handshake_len"`
	HandshakeSHA256    string            `json:"handshake_sha256"`
	JA3                string            `json:"ja3"`
	JA3Hash            string            `json:"ja3_hash"`
	JA3Sorted          string            `json:"ja3_sorted"`
	JA3SortedHash      string            `json:"ja3_sorted_hash"`
	JA4                string            `json:"ja4"`
	HasSNI             bool              `json:"has_sni"`
	SNIHost            string            `json:"sni_host,omitempty"`
	HasPreSharedKey    bool              `json:"has_pre_shared_key"`
}

type UTLSParseStatus struct {
	StrictOK             bool   `json:"strict_ok"`
	StrictError          string `json:"strict_error,omitempty"`
	BluntOK              bool   `json:"blunt_ok"`
	BluntError           string `json:"blunt_error,omitempty"`
	ParsedExtensionCount int    `json:"parsed_extension_count"`
}

type GREASESummary struct {
	CipherSuite      bool     `json:"cipher_suite"`
	ExtensionCount   int      `json:"extension_count"`
	ExtensionBodies  []string `json:"extension_bodies,omitempty"`
	SupportedGroup   bool     `json:"supported_group"`
	SupportedVersion bool     `json:"supported_version"`
	KeyShare         bool     `json:"key_share"`
	SignatureScheme  bool     `json:"signature_scheme"`
}

type CanonicalFingerprint struct {
	SchemaVersion           int               `json:"schema_version"`
	Meta                    CaptureMeta       `json:"meta"`
	SampleCount             int               `json:"sample_count"`
	RecordVersion           NamedUint16       `json:"record_version"`
	HandshakeVersion        NamedUint16       `json:"handshake_version"`
	SessionIDLen            int               `json:"session_id_len"`
	CipherSuites            []NamedUint16     `json:"cipher_suites"`
	CompressionMethods      []uint8           `json:"compression_methods"`
	ExtensionOrderShuffled  bool              `json:"extension_order_shuffled"`
	GREASE                  GREASESummary     `json:"grease"`
	CanonicalExtensions     []ParsedExtension `json:"canonical_extensions"`
	ObservedECHCipherSuites []string          `json:"observed_ech_cipher_suites,omitempty"`
	ObservedECHPayloadLens  []int             `json:"observed_ech_payload_lens,omitempty"`
	JA3Sample0              string            `json:"ja3_sample0"`
	JA3Sample0Hash          string            `json:"ja3_sample0_hash"`
	JA3Sorted               string            `json:"ja3_sorted"`
	JA3SortedHash           string            `json:"ja3_sorted_hash"`
	JA4                     string            `json:"ja4"`
	UTLS                    UTLSParseStatus   `json:"utls"`
	FingerprintHash         string            `json:"fingerprint_hash"`
}

type RawSampleRecord struct {
	Index           int      `json:"index"`
	RecordHex       string   `json:"record_hex"`
	HandshakeSHA256 string   `json:"handshake_sha256"`
	JA3             string   `json:"ja3"`
	JA3Hash         string   `json:"ja3_hash"`
	JA4             string   `json:"ja4"`
	ExtensionOrder  []string `json:"extension_order"`
}

type RawCaptureBundle struct {
	CapturedAt string                `json:"captured_at"`
	Canonical  *CanonicalFingerprint `json:"canonical"`
	Samples    []RawSampleRecord     `json:"samples"`
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func normalizeGREASE(v uint16) uint16 {
	if isGREASE(v) {
		return greasePlaceholder
	}
	return v
}

func lookupTLSVersionName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	case 0x0300:
		return "SSL3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func lookupCipherName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	if name, ok := dicttls.DictCipherSuiteValueIndexed[v]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", v)
}

func lookupExtensionName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	switch v {
	case extEncryptedClientHello:
		return "encrypted_client_hello"
	case extApplicationSettings:
		return "application_settings"
	case extApplicationSettingsNew:
		return "application_settings_new"
	case extTrustAnchors:
		return "trust_anchors"
	}
	if name, ok := dicttls.DictExtTypeValueIndexed[v]; ok {
		return name
	}
	return fmt.Sprintf("unknown_%04x", v)
}

func lookupGroupName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	switch v {
	case 0x11ec:
		return "X25519MLKEM768"
	case 0x6399:
		return "X25519Kyber768Draft00"
	case 0x11eb:
		return "SecP256r1MLKEM768"
	case 0x11ed:
		return "SecP384r1MLKEM1024"
	}
	if name, ok := dicttls.DictSupportedGroupsValueIndexed[v]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", v)
}

func lookupSignatureSchemeName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	switch v {
	case 0x0904:
		return "MLDSA44"
	case 0x0905:
		return "MLDSA65"
	case 0x0906:
		return "MLDSA87"
	}
	if name, ok := dicttls.DictSignatureSchemeValueIndexed[v]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", v)
}

func lookupCertCompressionName(v uint16) string {
	if name, ok := dicttls.DictCertificateCompressionAlgorithmValueIndexed[v]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", v)
}

func makeNamedUint16(v uint16, lookup func(uint16) string, normalize bool) NamedUint16 {
	g := isGREASE(v)
	id := v
	if normalize && g {
		id = greasePlaceholder
	}
	return NamedUint16{
		ID:       id,
		IDHex:    fmt.Sprintf("0x%04x", id),
		Name:     lookup(v),
		IsGREASE: g,
	}
}

// ParseRawClientHello parses a full TLS ClientHello record (starting with 0x16)
// or a bare ClientHello handshake message (starting with 0x01).
func ParseRawClientHello(raw []byte) (*ParsedSample, error) {
	if len(raw) < 4 {
		return nil, errors.New("input too short for TLS ClientHello")
	}

	var recVer uint16 = tls.VersionTLS10
	hsBytes := raw
	if raw[0] == 0x16 {
		if len(raw) < 5 {
			return nil, errors.New("truncated TLS record header")
		}
		recVer = uint16(raw[1])<<8 | uint16(raw[2])
		recLen := int(raw[3])<<8 | int(raw[4])
		if len(raw) != 5+recLen {
			return nil, fmt.Errorf("TLS record length mismatch: header=%d actual=%d", recLen, len(raw)-5)
		}
		hsBytes = raw[5:]
	}

	s := cryptobyte.String(hsBytes)
	var hsType uint8
	var hsBody cryptobyte.String
	if !s.ReadUint8(&hsType) || !s.ReadUint24LengthPrefixed(&hsBody) || !s.Empty() {
		return nil, errors.New("invalid TLS handshake framing")
	}
	if hsType != 1 {
		return nil, fmt.Errorf("expected ClientHello (1), got handshake type %d", hsType)
	}

	var hsVer uint16
	var random []byte
	var sessionID cryptobyte.String
	var cipherSuites cryptobyte.String
	var compMethods cryptobyte.String
	if !hsBody.ReadUint16(&hsVer) ||
		!hsBody.ReadBytes(&random, 32) ||
		!hsBody.ReadUint8LengthPrefixed(&sessionID) ||
		!hsBody.ReadUint16LengthPrefixed(&cipherSuites) ||
		!hsBody.ReadUint8LengthPrefixed(&compMethods) {
		return nil, errors.New("truncated ClientHello body")
	}

	if len(cipherSuites)%2 != 0 {
		return nil, errors.New("odd cipher_suites byte length")
	}

	hsSum := sha256.Sum256(hsBytes)
	sample := &ParsedSample{
		RecordVersion:      makeNamedUint16(recVer, lookupTLSVersionName, false),
		HandshakeVersion:   makeNamedUint16(hsVer, lookupTLSVersionName, false),
		RandomLen:          len(random),
		SessionIDLen:       len(sessionID),
		CompressionMethods: append([]uint8(nil), compMethods...),
		RecordLen:          len(raw),
		HandshakeLen:       len(hsBytes),
		HandshakeSHA256:    hex.EncodeToString(hsSum[:]),
	}

	for !cipherSuites.Empty() {
		var cs uint16
		if !cipherSuites.ReadUint16(&cs) {
			return nil, errors.New("unable to read cipher suite")
		}
		sample.CipherSuites = append(sample.CipherSuites, makeNamedUint16(cs, lookupCipherName, false))
	}

	if !hsBody.Empty() {
		var exts cryptobyte.String
		if !hsBody.ReadUint16LengthPrefixed(&exts) || !hsBody.Empty() {
			return nil, errors.New("invalid ClientHello extensions block")
		}
		seen := make(map[uint16]bool)
		for !exts.Empty() {
			var extID uint16
			var extBody cryptobyte.String
			if !exts.ReadUint16(&extID) || !exts.ReadUint16LengthPrefixed(&extBody) {
				return nil, errors.New("truncated ClientHello extension")
			}
			if seen[extID] {
				return nil, fmt.Errorf("duplicate extension 0x%04x", extID)
			}
			seen[extID] = true

			pe, err := parseExtension(extID, extBody)
			if err != nil {
				return nil, fmt.Errorf("extension 0x%04x (%s): %w", extID, lookupExtensionName(extID), err)
			}
			if pe.SNIPresent {
				sample.HasSNI = true
				sample.SNIHost = pe.SNIHost
			}
			if extID == extPreSharedKey {
				sample.HasPreSharedKey = true
			}
			sample.Extensions = append(sample.Extensions, pe)
		}
	}

	sample.JA3, sample.JA3Hash, sample.JA3Sorted, sample.JA3SortedHash = ComputeJA3(sample)
	sample.JA4 = ComputeJA4(sample)
	return sample, nil
}

func parseExtension(id uint16, body []byte) (ParsedExtension, error) {
	pe := ParsedExtension{
		ID:       id,
		IDHex:    fmt.Sprintf("0x%04x", id),
		Name:     lookupExtensionName(id),
		IsGREASE: isGREASE(id),
		RawLen:   len(body),
	}
	if pe.IsGREASE {
		pe.GREASEBodyHex = hex.EncodeToString(body)
		return pe, nil
	}

	s := cryptobyte.String(body)
	switch id {
	case extServerName:
		pe.SNIPresent = true
		if len(body) > 0 {
			var list cryptobyte.String
			if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
				return pe, errors.New("malformed server_name list")
			}
			for !list.Empty() {
				var nameType uint8
				var host cryptobyte.String
				if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&host) {
					return pe, errors.New("malformed server_name entry")
				}
				if nameType == 0 && pe.SNIHost == "" {
					pe.SNIHost = string(host)
				}
			}
		}

	case extSupportedGroups:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() || len(list)%2 != 0 {
			return pe, errors.New("malformed supported_groups")
		}
		for !list.Empty() {
			var g uint16
			if !list.ReadUint16(&g) {
				return pe, errors.New("truncated supported_group")
			}
			pe.SupportedGroups = append(pe.SupportedGroups, makeNamedUint16(g, lookupGroupName, false))
		}

	case extECPointFormats:
		var list cryptobyte.String
		if !s.ReadUint8LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed ec_point_formats")
		}
		pe.ECPointFormats = append([]uint8(nil), list...)

	case extSignatureAlgorithms, extSignatureAlgorithmsCert, extDelegatedCredentials:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() || len(list)%2 != 0 {
			return pe, errors.New("malformed signature_algorithms")
		}
		for !list.Empty() {
			var sig uint16
			if !list.ReadUint16(&sig) {
				return pe, errors.New("truncated signature_scheme")
			}
			pe.SignatureAlgorithms = append(pe.SignatureAlgorithms, makeNamedUint16(sig, lookupSignatureSchemeName, false))
		}

	case extALPN:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed alpn")
		}
		for !list.Empty() {
			var proto cryptobyte.String
			if !list.ReadUint8LengthPrefixed(&proto) {
				return pe, errors.New("truncated alpn entry")
			}
			pe.ALPN = append(pe.ALPN, string(proto))
		}

	case extApplicationSettings, extApplicationSettingsNew:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed alps")
		}
		for !list.Empty() {
			var proto cryptobyte.String
			if !list.ReadUint8LengthPrefixed(&proto) {
				return pe, errors.New("truncated alps entry")
			}
			pe.ALPS = append(pe.ALPS, string(proto))
		}

	case extCompressCertificate:
		var list cryptobyte.String
		if !s.ReadUint8LengthPrefixed(&list) || !s.Empty() || len(list)%2 != 0 {
			return pe, errors.New("malformed compress_certificate")
		}
		for !list.Empty() {
			var algo uint16
			if !list.ReadUint16(&algo) {
				return pe, errors.New("truncated compress_certificate algo")
			}
			pe.CertCompression = append(pe.CertCompression, makeNamedUint16(algo, lookupCertCompressionName, false))
		}

	case extRecordSizeLimit:
		var limit uint16
		if !s.ReadUint16(&limit) || !s.Empty() {
			return pe, errors.New("malformed record_size_limit")
		}
		pe.RecordSizeLimit = &limit

	case extSupportedVersions:
		var list cryptobyte.String
		if !s.ReadUint8LengthPrefixed(&list) || !s.Empty() || len(list)%2 != 0 {
			return pe, errors.New("malformed supported_versions")
		}
		for !list.Empty() {
			var v uint16
			if !list.ReadUint16(&v) {
				return pe, errors.New("truncated supported_version")
			}
			pe.SupportedVersions = append(pe.SupportedVersions, makeNamedUint16(v, lookupTLSVersionName, false))
		}

	case extPSKKeyExchangeModes:
		var list cryptobyte.String
		if !s.ReadUint8LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed psk_key_exchange_modes")
		}
		pe.PSKModes = append([]uint8(nil), list...)

	case extKeyShare:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed key_share")
		}
		for !list.Empty() {
			var group uint16
			var key cryptobyte.String
			if !list.ReadUint16(&group) || !list.ReadUint16LengthPrefixed(&key) {
				return pe, errors.New("truncated key_share entry")
			}
			ks := ParsedKeyShare{
				Group:    lookupGroupName(group),
				GroupID:  group,
				GroupHex: fmt.Sprintf("0x%04x", group),
				KeyLen:   len(key),
				IsGREASE: isGREASE(group),
			}
			if ks.IsGREASE {
				ks.GREASEKeyHex = hex.EncodeToString(key)
			}
			pe.KeyShares = append(pe.KeyShares, ks)
		}

	case extEncryptedClientHello:
		var chType uint8
		if !s.ReadUint8(&chType) {
			return pe, errors.New("malformed encrypted_client_hello type")
		}
		if chType == 0 {
			var kdfID, aeadID uint16
			var configID uint8
			var enc, payload cryptobyte.String
			if !s.ReadUint16(&kdfID) || !s.ReadUint16(&aeadID) || !s.ReadUint8(&configID) ||
				!s.ReadUint16LengthPrefixed(&enc) || !s.ReadUint16LengthPrefixed(&payload) || !s.Empty() {
				return pe, errors.New("malformed outer encrypted_client_hello")
			}
			pe.ECH = &ParsedECH{
				ClientHelloType: chType,
				KDFID:           kdfID,
				AEADID:          aeadID,
				EncKeyLen:       len(enc),
				PayloadLen:      len(payload),
			}
		} else {
			pe.ECH = &ParsedECH{ClientHelloType: chType}
		}

	case extTrustAnchors:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
			return pe, errors.New("malformed trust_anchors")
		}
		for !list.Empty() {
			var aid cryptobyte.String
			if !list.ReadUint8LengthPrefixed(&aid) || aid.Empty() {
				return pe, errors.New("malformed trust_anchor_id")
			}
			pe.TrustAnchorIDs = append(pe.TrustAnchorIDs, hex.EncodeToString(aid))
		}

	case extRenegotiationInfo:
		pe.RenegotiationInfoHex = hex.EncodeToString(body)

	case extStatusRequest:
		pe.StatusRequestHex = hex.EncodeToString(body)

	case extPadding, extSessionTicket, extPreSharedKey:
		// Intentionally omit raw bytes (volatile length / ticket bytes).

	default:
		if len(body) > 0 && len(body) <= 64 {
			pe.RawHex = hex.EncodeToString(body)
		}
	}

	return pe, nil
}

func ComputeJA3(sample *ParsedSample) (ja3Str, ja3Hash, ja3SortedStr, ja3SortedHash string) {
	var ciphers []string
	for _, c := range sample.CipherSuites {
		if !c.IsGREASE {
			ciphers = append(ciphers, fmt.Sprintf("%d", c.ID))
		}
	}

	var extIDs []uint16
	var exts []string
	var groups []string
	var pointFormats []string
	for _, ext := range sample.Extensions {
		if ext.IsGREASE {
			continue
		}
		extIDs = append(extIDs, ext.ID)
		exts = append(exts, fmt.Sprintf("%d", ext.ID))
		if ext.ID == extSupportedGroups {
			for _, g := range ext.SupportedGroups {
				if !g.IsGREASE {
					groups = append(groups, fmt.Sprintf("%d", g.ID))
				}
			}
		}
		if ext.ID == extECPointFormats {
			for _, pf := range ext.ECPointFormats {
				pointFormats = append(pointFormats, fmt.Sprintf("%d", pf))
			}
		}
	}

	ja3Str = fmt.Sprintf("%d,%s,%s,%s,%s",
		sample.HandshakeVersion.ID,
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(groups, "-"),
		strings.Join(pointFormats, "-"),
	)
	sum := md5.Sum([]byte(ja3Str))
	ja3Hash = hex.EncodeToString(sum[:])

	sortedIDs := append([]uint16(nil), extIDs...)
	sort.Slice(sortedIDs, func(i, j int) bool { return sortedIDs[i] < sortedIDs[j] })
	sortedExts := make([]string, len(sortedIDs))
	for i, id := range sortedIDs {
		sortedExts[i] = fmt.Sprintf("%d", id)
	}
	ja3SortedStr = fmt.Sprintf("%d,%s,%s,%s,%s",
		sample.HandshakeVersion.ID,
		strings.Join(ciphers, "-"),
		strings.Join(sortedExts, "-"),
		strings.Join(groups, "-"),
		strings.Join(pointFormats, "-"),
	)
	sortedSum := md5.Sum([]byte(ja3SortedStr))
	ja3SortedHash = hex.EncodeToString(sortedSum[:])
	return ja3Str, ja3Hash, ja3SortedStr, ja3SortedHash
}

func ComputeJA4(sample *ParsedSample) string {
	// Determine TLS version from supported_versions (max non-GREASE), falling back to HandshakeVersion.
	maxVer := sample.HandshakeVersion.ID
	var alpnFirst string
	var hasSigAlgs bool
	var sigAlgs []string
	var extHexes []string
	nonGREASEExts := 0

	for _, ext := range sample.Extensions {
		if ext.IsGREASE {
			continue
		}
		nonGREASEExts++
		if ext.ID == extSupportedVersions {
			var best uint16
			for _, v := range ext.SupportedVersions {
				if !v.IsGREASE && v.ID > best {
					best = v.ID
				}
			}
			if best != 0 {
				maxVer = best
			}
		}
		if ext.ID == extALPN && len(ext.ALPN) > 0 && alpnFirst == "" {
			alpnFirst = ext.ALPN[0]
		}
		if ext.ID == extSignatureAlgorithms {
			hasSigAlgs = true
			for _, sig := range ext.SignatureAlgorithms {
				if !sig.IsGREASE {
					sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sig.ID))
				}
			}
		}
		if ext.ID != extServerName && ext.ID != extALPN {
			extHexes = append(extHexes, fmt.Sprintf("%04x", ext.ID))
		}
	}

	verCode := "00"
	switch maxVer {
	case 0x0304:
		verCode = "13"
	case 0x0303:
		verCode = "12"
	case 0x0302:
		verCode = "11"
	case 0x0301:
		verCode = "10"
	}

	sniCode := "i"
	if sample.HasSNI {
		sniCode = "d"
	}

	var cipherHexes []string
	for _, c := range sample.CipherSuites {
		if !c.IsGREASE {
			cipherHexes = append(cipherHexes, fmt.Sprintf("%04x", c.ID))
		}
	}

	cipherCount := len(cipherHexes)
	if cipherCount > 99 {
		cipherCount = 99
	}
	extCount := nonGREASEExts
	if extCount > 99 {
		extCount = 99
	}

	alpnCode := ja4ALPNCode(alpnFirst)
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verCode, sniCode, cipherCount, extCount, alpnCode)

	sort.Strings(cipherHexes)
	ja4b := "000000000000"
	if len(cipherHexes) > 0 {
		h := sha256.Sum256([]byte(strings.Join(cipherHexes, ",")))
		ja4b = hex.EncodeToString(h[:])[:12]
	}

	sort.Strings(extHexes)
	ja4c := "000000000000"
	if len(extHexes) > 0 || len(sigAlgs) > 0 {
		cInput := strings.Join(extHexes, ",")
		if hasSigAlgs && len(sigAlgs) > 0 {
			cInput += "_" + strings.Join(sigAlgs, ",")
		}
		h := sha256.Sum256([]byte(cInput))
		ja4c = hex.EncodeToString(h[:])[:12]
	}

	return fmt.Sprintf("%s_%s_%s", ja4a, ja4b, ja4c)
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func ja4ALPNCode(proto string) string {
	if len(proto) == 0 {
		return "00"
	}
	first := proto[0]
	last := proto[len(proto)-1]
	if isASCIIAlnum(first) && isASCIIAlnum(last) {
		return string([]byte{first, last})
	}
	hexStr := hex.EncodeToString([]byte(proto))
	if len(hexStr) < 2 {
		return "00"
	}
	return string([]byte{hexStr[0], hexStr[len(hexStr)-1]})
}

func CheckUTLSParse(raw []byte) UTLSParseStatus {
	var status UTLSParseStatus

	strictFP := &tls.Fingerprinter{AllowBluntMimicry: false}
	if spec, err := strictFP.RawClientHello(raw); err != nil {
		status.StrictError = err.Error()
	} else {
		status.StrictOK = true
		status.ParsedExtensionCount = len(spec.Extensions)
	}

	bluntFP := &tls.Fingerprinter{AllowBluntMimicry: true}
	if spec, err := bluntFP.RawClientHello(raw); err != nil {
		status.BluntError = err.Error()
	} else {
		status.BluntOK = true
		if status.ParsedExtensionCount == 0 {
			status.ParsedExtensionCount = len(spec.Extensions)
		}
	}

	return status
}

func normalizedExtensionOrder(sample *ParsedSample) []string {
	order := make([]string, 0, len(sample.Extensions))
	for _, ext := range sample.Extensions {
		if ext.IsGREASE {
			order = append(order, "GREASE:"+ext.GREASEBodyHex)
			continue
		}
		order = append(order, fmt.Sprintf("0x%04x", ext.ID))
	}
	return order
}

func canonicalizeExtensions(exts []ParsedExtension, shuffled bool) []ParsedExtension {
	out := make([]ParsedExtension, 0, len(exts))
	for _, ext := range exts {
		cp := ext
		if cp.IsGREASE {
			cp.ID = greasePlaceholder
			cp.IDHex = fmt.Sprintf("0x%04x", greasePlaceholder)
		}
		if cp.ID == extServerName {
			cp.SNIHost = ""
			cp.RawLen = 0
		}
		if cp.ID == extPadding {
			cp.RawLen = 0
		}
		if cp.ID == extSessionTicket {
			cp.RawLen = 0
		}
		if cp.SupportedGroups != nil {
			groups := make([]NamedUint16, len(cp.SupportedGroups))
			for i, g := range cp.SupportedGroups {
				if g.IsGREASE {
					groups[i] = NamedUint16{ID: greasePlaceholder, IDHex: "0x0a0a", Name: "GREASE", IsGREASE: true}
				} else {
					groups[i] = g
				}
			}
			cp.SupportedGroups = groups
		}
		if cp.SupportedVersions != nil {
			vers := make([]NamedUint16, len(cp.SupportedVersions))
			for i, v := range cp.SupportedVersions {
				if v.IsGREASE {
					vers[i] = NamedUint16{ID: greasePlaceholder, IDHex: "0x0a0a", Name: "GREASE", IsGREASE: true}
				} else {
					vers[i] = v
				}
			}
			cp.SupportedVersions = vers
		}
		if cp.SignatureAlgorithms != nil {
			sigs := make([]NamedUint16, len(cp.SignatureAlgorithms))
			for i, sig := range cp.SignatureAlgorithms {
				if sig.IsGREASE {
					sigs[i] = NamedUint16{ID: greasePlaceholder, IDHex: "0x0a0a", Name: "GREASE", IsGREASE: true}
				} else {
					sigs[i] = sig
				}
			}
			cp.SignatureAlgorithms = sigs
		}
		if cp.KeyShares != nil {
			shares := make([]ParsedKeyShare, len(cp.KeyShares))
			for i, ks := range cp.KeyShares {
				shares[i] = ks
				if ks.IsGREASE {
					shares[i].GroupID = greasePlaceholder
					shares[i].GroupHex = "0x0a0a"
					shares[i].Group = "GREASE"
				}
			}
			cp.KeyShares = shares
		}
		if cp.ECH != nil {
			echCopy := *cp.ECH
			if echCopy.ClientHelloType == 0 {
				// GREASE ECH KDF/AEAD and payload length can rotate randomly per connection.
				echCopy.KDFID = 0
				echCopy.AEADID = 0
				echCopy.PayloadLen = 0
			}
			cp.ECH = &echCopy
		}
		if cp.ID == extKeyShare || cp.ID == extEncryptedClientHello {
			cp.RawLen = 0
		}
		out = append(out, cp)
	}

	if shuffled {
		sort.Slice(out, func(i, j int) bool {
			if out[i].ID != out[j].ID {
				return out[i].ID < out[j].ID
			}
			return out[i].GREASEBodyHex < out[j].GREASEBodyHex
		})
	}

	return out
}

func canonicalizeCiphers(ciphers []NamedUint16) []NamedUint16 {
	out := make([]NamedUint16, len(ciphers))
	for i, c := range ciphers {
		if c.IsGREASE {
			out[i] = NamedUint16{ID: greasePlaceholder, IDHex: "0x0a0a", Name: "GREASE", IsGREASE: true}
		} else {
			out[i] = c
		}
	}
	return out
}

func AggregateSamples(meta CaptureMeta, samples []*ParsedSample, rawSamples [][]byte, capturedAt string) (*CanonicalFingerprint, *RawCaptureBundle, error) {
	if len(samples) == 0 || len(samples) != len(rawSamples) {
		return nil, nil, errors.New("samples and rawSamples must be non-empty and equal length")
	}

	s0 := samples[0]
	order0 := normalizedExtensionOrder(s0)
	shuffled := false
	echLenSet := make(map[int]bool)
	echSuiteSet := make(map[string]bool)

	for i, s := range samples {
		if i > 0 {
			orderI := normalizedExtensionOrder(s)
			if len(orderI) != len(order0) {
				shuffled = true
			} else {
				for idx := range order0 {
					if order0[idx] != orderI[idx] {
						shuffled = true
						break
					}
				}
			}
		}
		for _, ext := range s.Extensions {
			if ext.ECH != nil {
				if ext.ECH.PayloadLen > 0 {
					echLenSet[ext.ECH.PayloadLen] = true
				}
				if ext.ECH.KDFID != 0 || ext.ECH.AEADID != 0 {
					echSuiteSet[fmt.Sprintf("0x%04x/0x%04x", ext.ECH.KDFID, ext.ECH.AEADID)] = true
				}
			}
		}
	}

	var echLens []int
	for l := range echLenSet {
		echLens = append(echLens, l)
	}
	sort.Ints(echLens)

	var echSuites []string
	for cs := range echSuiteSet {
		echSuites = append(echSuites, cs)
	}
	sort.Strings(echSuites)

	var greaseSummary GREASESummary
	for _, c := range s0.CipherSuites {
		if c.IsGREASE {
			greaseSummary.CipherSuite = true
		}
	}
	for _, ext := range s0.Extensions {
		if ext.IsGREASE {
			greaseSummary.ExtensionCount++
			greaseSummary.ExtensionBodies = append(greaseSummary.ExtensionBodies, ext.GREASEBodyHex)
		}
		for _, g := range ext.SupportedGroups {
			if g.IsGREASE {
				greaseSummary.SupportedGroup = true
			}
		}
		for _, v := range ext.SupportedVersions {
			if v.IsGREASE {
				greaseSummary.SupportedVersion = true
			}
		}
		for _, ks := range ext.KeyShares {
			if ks.IsGREASE {
				greaseSummary.KeyShare = true
			}
		}
		for _, sig := range ext.SignatureAlgorithms {
			if sig.IsGREASE {
				greaseSummary.SignatureScheme = true
			}
		}
	}
	sort.Strings(greaseSummary.ExtensionBodies)

	canonicalExts := canonicalizeExtensions(s0.Extensions, shuffled)
	canonicalCiphers := canonicalizeCiphers(s0.CipherSuites)

	fp := &CanonicalFingerprint{
		SchemaVersion:           1,
		Meta:                    meta,
		SampleCount:             len(samples),
		RecordVersion:           s0.RecordVersion,
		HandshakeVersion:        s0.HandshakeVersion,
		SessionIDLen:            s0.SessionIDLen,
		CipherSuites:            canonicalCiphers,
		CompressionMethods:      append([]uint8(nil), s0.CompressionMethods...),
		ExtensionOrderShuffled:  shuffled,
		GREASE:                  greaseSummary,
		CanonicalExtensions:     canonicalExts,
		ObservedECHCipherSuites: echSuites,
		ObservedECHPayloadLens:  echLens,
		JA3Sample0:              s0.JA3,
		JA3Sample0Hash:          s0.JA3Hash,
		JA3Sorted:               s0.JA3Sorted,
		JA3SortedHash:           s0.JA3SortedHash,
		JA4:                     s0.JA4,
		UTLS:                    CheckUTLSParse(rawSamples[0]),
	}

	hashInput := struct {
		RecordVersion          NamedUint16       `json:"record_version"`
		HandshakeVersion       NamedUint16       `json:"handshake_version"`
		SessionIDLen           int               `json:"session_id_len"`
		CipherSuites           []NamedUint16     `json:"cipher_suites"`
		CompressionMethods     []uint8           `json:"compression_methods"`
		ExtensionOrderShuffled bool              `json:"extension_order_shuffled"`
		GREASE                 GREASESummary     `json:"grease"`
		CanonicalExtensions    []ParsedExtension `json:"canonical_extensions"`
		JA3SortedHash          string            `json:"ja3_sorted_hash"`
		JA4                    string            `json:"ja4"`
	}{
		RecordVersion:          fp.RecordVersion,
		HandshakeVersion:       fp.HandshakeVersion,
		SessionIDLen:           fp.SessionIDLen,
		CipherSuites:           fp.CipherSuites,
		CompressionMethods:     fp.CompressionMethods,
		ExtensionOrderShuffled: fp.ExtensionOrderShuffled,
		GREASE:                 fp.GREASE,
		CanonicalExtensions:    fp.CanonicalExtensions,
		JA3SortedHash:          fp.JA3SortedHash,
		JA4:                    fp.JA4,
	}
	encoded, err := json.Marshal(hashInput)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal canonical hash input: %w", err)
	}
	h := sha256.Sum256(encoded)
	fp.FingerprintHash = hex.EncodeToString(h[:])

	rawRecords := make([]RawSampleRecord, len(samples))
	for i, s := range samples {
		rawRecords[i] = RawSampleRecord{
			Index:           i,
			RecordHex:       hex.EncodeToString(rawSamples[i]),
			HandshakeSHA256: s.HandshakeSHA256,
			JA3:             s.JA3,
			JA3Hash:         s.JA3Hash,
			JA4:             s.JA4,
			ExtensionOrder:  normalizedExtensionOrder(s),
		}
	}

	bundle := &RawCaptureBundle{
		CapturedAt: capturedAt,
		Canonical:  fp,
		Samples:    rawRecords,
	}
	return fp, bundle, nil
}
