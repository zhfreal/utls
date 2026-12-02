package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CaptureServerConfig struct {
	ListenAddr    string
	ReadyFile     string
	ExpectedSNI   string
	TargetSamples int
	Timeout       time.Duration
	ConnTimeout   time.Duration
}

// tlsAlertInternalError is a fatal TLS 1.2/1.3 internal_error (80) alert.
var tlsAlertInternalError = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50}

func writeReadyFileAtomic(path, addr string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ready-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(addr + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

func readClientHelloRecord(conn net.Conn, connTimeout time.Duration) ([]byte, error) {
	if connTimeout <= 0 {
		connTimeout = 5 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(connTimeout))

	var hsBuf bytes.Buffer
	var firstRecordHeader [5]byte
	var expectedHSLen = -1
	recordCount := 0

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, fmt.Errorf("read TLS record header: %w", err)
		}
		if hdr[0] != 0x16 {
			return nil, fmt.Errorf("unexpected TLS content type 0x%02x (expected 0x16 handshake)", hdr[0])
		}
		recLen := int(hdr[3])<<8 | int(hdr[4])
		if recLen == 0 || recLen > 16384+2048 {
			return nil, fmt.Errorf("invalid TLS record length %d", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, fmt.Errorf("read TLS record payload: %w", err)
		}
		if recordCount == 0 {
			firstRecordHeader = hdr
		}
		recordCount++
		hsBuf.Write(payload)

		if expectedHSLen < 0 && hsBuf.Len() >= 4 {
			b := hsBuf.Bytes()
			if b[0] != 1 {
				return nil, fmt.Errorf("expected ClientHello handshake type 1, got %d", b[0])
			}
			hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			if hsLen <= 0 || hsLen > 65535 {
				return nil, fmt.Errorf("invalid ClientHello handshake length %d", hsLen)
			}
			expectedHSLen = 4 + hsLen
		}

		if expectedHSLen > 0 && hsBuf.Len() >= expectedHSLen {
			break
		}
		if hsBuf.Len() > 65535+4 {
			return nil, errors.New("ClientHello exceeded 64KiB limit")
		}
	}

	hsBytes := hsBuf.Bytes()[:expectedHSLen]
	if len(hsBytes) > 65535 {
		return nil, fmt.Errorf("reassembled ClientHello length %d exceeds single TLS record capacity", len(hsBytes))
	}

	out := make([]byte, 5+len(hsBytes))
	out[0] = firstRecordHeader[0]
	out[1] = firstRecordHeader[1]
	out[2] = firstRecordHeader[2]
	out[3] = byte(len(hsBytes) >> 8)
	out[4] = byte(len(hsBytes))
	copy(out[5:], hsBytes)

	_, _ = conn.Write(tlsAlertInternalError)
	return out, nil
}

// RunCaptureServer starts an ephemeral TCP listener that captures cold TLS ClientHello records.
func RunCaptureServer(ctx context.Context, cfg CaptureServerConfig) ([][]byte, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.TargetSamples <= 0 {
		cfg.TargetSamples = 5
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 90 * time.Second
	}
	if cfg.ConnTimeout <= 0 {
		cfg.ConnTimeout = 5 * time.Second
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	defer ln.Close()

	if cfg.ReadyFile != "" {
		if err := writeReadyFileAtomic(cfg.ReadyFile, ln.Addr().String()); err != nil {
			return nil, fmt.Errorf("write ready file: %w", err)
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	go func() {
		<-runCtx.Done()
		_ = ln.Close()
	}()

	var (
		mu        sync.Mutex
		collected [][]byte
		wg        sync.WaitGroup
	)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				break
			}
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()

			raw, err := readClientHelloRecord(c, cfg.ConnTimeout)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[fp-capture] ignoring connection from %s: %v\n", c.RemoteAddr(), err)
				return
			}

			parsed, err := ParseRawClientHello(raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[fp-capture] ignoring malformed ClientHello from %s: %v\n", c.RemoteAddr(), err)
				return
			}

			if cfg.ExpectedSNI != "" && !strings.EqualFold(parsed.SNIHost, cfg.ExpectedSNI) {
				fmt.Fprintf(os.Stderr, "[fp-capture] skipping ClientHello with SNI %q (expected %q)\n", parsed.SNIHost, cfg.ExpectedSNI)
				return
			}
			if parsed.HasPreSharedKey {
				fmt.Fprintf(os.Stderr, "[fp-capture] skipping resumed ClientHello (contains pre_shared_key)\n")
				return
			}

			mu.Lock()
			if len(collected) < cfg.TargetSamples {
				collected = append(collected, raw)
				count := len(collected)
				mu.Unlock()
				fmt.Fprintf(os.Stderr, "[fp-capture] captured cold ClientHello %d/%d (SNI=%q, bytes=%d, JA4=%s)\n",
					count, cfg.TargetSamples, parsed.SNIHost, len(raw), parsed.JA4)
				if count >= cfg.TargetSamples {
					cancel()
				}
				return
			}
			mu.Unlock()
		}(conn)
	}

	wg.Wait()

	if len(collected) == 0 {
		return nil, fmt.Errorf("no matching cold ClientHello captured before timeout (%s)", cfg.Timeout)
	}
	return collected, nil
}
