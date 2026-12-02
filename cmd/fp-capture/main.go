package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "capture":
		err = runCaptureCmd(os.Args[2:])
	case "parse":
		err = runParseCmd(os.Args[2:])
	case "chromium-roots":
		err = runChromiumRootsCmd(os.Args[2:])
	case "merge":
		err = runMergeCmd(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `fp-capture - Browser TLS ClientHello fingerprint capture & analysis CLI

Usage:
  fp-capture capture [flags]
  fp-capture parse -hex <file> [flags]
  fp-capture chromium-roots [flags]
  fp-capture merge [flags]
`)
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func writeTextFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func runCaptureCmd(args []string) error {
	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	target := fs.String("target", "", "target identifier (e.g. chrome-linux)")
	browser := fs.String("browser", "", "browser name (e.g. chrome)")
	browserVer := fs.String("browser-version", "", "browser version string")
	osName := fs.String("os", runtime.GOOS, "operating system name")
	archName := fs.String("arch", runtime.GOARCH, "CPU architecture")
	listenAddr := fs.String("listen", "127.0.0.1:0", "TCP listen address")
	readyFile := fs.String("ready-file", "", "file path to write bound listen address")
	expectedSNI := fs.String("expected-sni", "", "expected SNI hostname filter")
	samplesTarget := fs.Int("samples", 5, "number of cold ClientHello samples to capture")
	timeout := fs.Duration("timeout", 90*time.Second, "capture server timeout")
	outPath := fs.String("out", "", "path to write canonical JSON")
	artifactDir := fs.String("artifact-dir", "", "directory to write canonical.json, raw_bundle.json, .hex, .md, and _spec.go.txt")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		*target = "unknown-target"
	}
	if *browser == "" {
		*browser = *target
	}

	rawSamples, err := RunCaptureServer(context.Background(), CaptureServerConfig{
		ListenAddr:    *listenAddr,
		ReadyFile:     *readyFile,
		ExpectedSNI:   *expectedSNI,
		TargetSamples: *samplesTarget,
		Timeout:       *timeout,
	})
	if err != nil {
		return err
	}

	parsedSamples := make([]*ParsedSample, len(rawSamples))
	for i, raw := range rawSamples {
		p, err := ParseRawClientHello(raw)
		if err != nil {
			return fmt.Errorf("parse captured sample %d: %w", i, err)
		}
		parsedSamples[i] = p
	}

	meta := CaptureMeta{
		Target:         *target,
		Browser:        *browser,
		BrowserVersion: *browserVer,
		OS:             *osName,
		Arch:           *archName,
		Transport:      "tcp",
	}
	now := time.Now().UTC().Format(time.RFC3339)
	canonical, bundle, err := AggregateSamples(meta, parsedSamples, rawSamples, now)
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := writeJSONFile(*outPath, canonical); err != nil {
			return err
		}
	}

	if *artifactDir != "" {
		if err := os.MkdirAll(*artifactDir, 0o755); err != nil {
			return err
		}
		if err := writeJSONFile(filepath.Join(*artifactDir, "canonical.json"), canonical); err != nil {
			return err
		}
		if err := writeJSONFile(filepath.Join(*artifactDir, "raw_bundle.json"), bundle); err != nil {
			return err
		}
		if err := writeTextFile(filepath.Join(*artifactDir, *target+"_clienthello.hex"), hex.EncodeToString(rawSamples[0])+"\n"); err != nil {
			return err
		}
		if err := writeTextFile(filepath.Join(*artifactDir, *target+"_clienthello.md"), RenderClientHelloMarkdown(canonical, rawSamples[0])); err != nil {
			return err
		}
		if err := writeTextFile(filepath.Join(*artifactDir, *target+"_spec.go.txt"), RenderUTLSSpecSnippet(canonical)); err != nil {
			return err
		}
	}

	if *outPath == "" && *artifactDir == "" {
		encoded, err := json.MarshalIndent(canonical, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
	}

	return nil
}

func decodeHexFile(path string) ([]byte, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	clean := strings.Join(strings.Fields(string(text)), "")
	return hex.DecodeString(clean)
}

func runParseCmd(args []string) error {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	hexPath := fs.String("hex", "", "path to hex-encoded ClientHello fixture")
	target := fs.String("target", "", "target name")
	browser := fs.String("browser", "", "browser name")
	browserVer := fs.String("browser-version", "", "browser version")
	outPath := fs.String("out", "", "output canonical JSON path")
	mdOut := fs.String("md-out", "", "output Markdown summary path")
	goOut := fs.String("go-out", "", "output uTLS ClientHelloSpec snippet path")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hexPath == "" {
		return errors.New("-hex is required")
	}

	raw, err := decodeHexFile(*hexPath)
	if err != nil {
		return err
	}
	sample, err := ParseRawClientHello(raw)
	if err != nil {
		return err
	}

	tName := *target
	if tName == "" {
		base := filepath.Base(*hexPath)
		tName = strings.TrimSuffix(base, filepath.Ext(base))
	}
	bName := *browser
	if bName == "" {
		bName = tName
	}

	meta := CaptureMeta{
		Target:         tName,
		Browser:        bName,
		BrowserVersion: *browserVer,
		Transport:      "tcp",
	}
	canonical, _, err := AggregateSamples(meta, []*ParsedSample{sample}, [][]byte{raw}, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := writeJSONFile(*outPath, canonical); err != nil {
			return err
		}
	} else {
		encoded, err := json.MarshalIndent(canonical, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
	}

	if *mdOut != "" {
		if err := writeTextFile(*mdOut, RenderClientHelloMarkdown(canonical, raw)); err != nil {
			return err
		}
	}
	if *goOut != "" {
		if err := writeTextFile(*goOut, RenderUTLSSpecSnippet(canonical)); err != nil {
			return err
		}
	}

	return nil
}

func runChromiumRootsCmd(args []string) error {
	fs := flag.NewFlagSet("chromium-roots", flag.ContinueOnError)
	tag := fs.String("tag", "main", "Chromium git tag or 'main'")
	filePath := fs.String("file", "", "local root_store.textproto file (offline mode)")
	outPath := fs.String("out", "", "output JSON path")
	goOut := fs.String("go-out", "", "output Go snippet path")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var store *ChromiumRootStore
	var err error
	if *filePath != "" {
		data, readErr := os.ReadFile(*filePath)
		if readErr != nil {
			return readErr
		}
		store, err = ParseRootStoreTextproto(string(data))
		if err != nil {
			return err
		}
		store.Tag = *tag
		store.SourceURL = *filePath
	} else {
		store, err = FetchChromiumRootStore(context.Background(), *tag)
		if err != nil {
			return err
		}
	}

	if *outPath != "" {
		if err := writeJSONFile(*outPath, store); err != nil {
			return err
		}
	} else {
		encoded, err := json.MarshalIndent(store, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
	}

	if *goOut != "" {
		if err := writeTextFile(*goOut, FormatTrustAnchorGoSnippet("chromiumTrustAnchorIDs", store)); err != nil {
			return err
		}
	}

	return nil
}

func majorVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	parts := strings.SplitN(v, ".", 2)
	return parts[0]
}

type MergeResult struct {
	Changed         bool
	ChangedCount    int
	Entries         []MergeReportEntry
	RootStore       *ChromiumRootStore
	RootStoreStatus string
	SummaryMarkdown string
}

func mergeFingerprints(inputDir, fingerprintsDir string, force bool) (*MergeResult, error) {
	if err := os.MkdirAll(fingerprintsDir, 0o755); err != nil {
		return nil, err
	}

	incoming := make(map[string]*CanonicalFingerprint)
	var incomingRootStore *ChromiumRootStore

	err := filepath.WalkDir(inputDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		base := d.Name()
		if base == "canonical.json" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var fp CanonicalFingerprint
			if err := json.Unmarshal(data, &fp); err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			if fp.Meta.Target == "" {
				return fmt.Errorf("%s missing meta.target", path)
			}
			incoming[fp.Meta.Target] = &fp
		} else if base == "chromium_root_store.json" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var store ChromiumRootStore
			if err := json.Unmarshal(data, &store); err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			incomingRootStore = &store
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Also load existing tracked snapshots so SUMMARY.md retains all targets.
	existing := make(map[string]*CanonicalFingerprint)
	dirEntries, err := os.ReadDir(fingerprintsDir)
	if err != nil {
		return nil, err
	}
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		if de.Name() == "chromium_root_store.json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(fingerprintsDir, de.Name()))
		if err != nil {
			return nil, err
		}
		var fp CanonicalFingerprint
		if err := json.Unmarshal(data, &fp); err != nil {
			return nil, fmt.Errorf("parse existing %s: %w", de.Name(), err)
		}
		target := fp.Meta.Target
		if target == "" {
			target = strings.TrimSuffix(de.Name(), ".json")
		}
		existing[target] = &fp
	}

	allTargetsMap := make(map[string]bool)
	for t := range incoming {
		allTargetsMap[t] = true
	}
	for t := range existing {
		allTargetsMap[t] = true
	}
	var allTargets []string
	for t := range allTargetsMap {
		allTargets = append(allTargets, t)
	}
	sort.Strings(allTargets)

	res := &MergeResult{}
	for _, target := range allTargets {
		newFP, hasNew := incoming[target]
		oldFP, hasOld := existing[target]

		if !hasNew {
			res.Entries = append(res.Entries, MergeReportEntry{
				Target:         target,
				Browser:        oldFP.Meta.Browser,
				BrowserVersion: oldFP.Meta.BrowserVersion,
				OS:             oldFP.Meta.OS,
				Arch:           oldFP.Meta.Arch,
				Status:         "unchanged",
				Reason:         "retained (not in run)",
				NewHash:        oldFP.FingerprintHash,
				JA4:            oldFP.JA4,
				UTLSStrictOK:   oldFP.UTLS.StrictOK,
				UTLSBluntOK:    oldFP.UTLS.BluntOK,
				Shuffled:       oldFP.ExtensionOrderShuffled,
			})
			continue
		}

		status := "unchanged"
		reason := ""
		shouldWrite := false

		if !hasOld {
			status = "added"
			reason = "new target"
			shouldWrite = true
		} else if force {
			status = "updated"
			reason = "force"
			shouldWrite = true
		} else if newFP.FingerprintHash != oldFP.FingerprintHash {
			status = "updated"
			reason = "fingerprint changed"
			shouldWrite = true
		} else if majorVersion(newFP.Meta.BrowserVersion) != majorVersion(oldFP.Meta.BrowserVersion) &&
			majorVersion(newFP.Meta.BrowserVersion) != "" {
			status = "updated"
			reason = fmt.Sprintf("major version %s -> %s", majorVersion(oldFP.Meta.BrowserVersion), majorVersion(newFP.Meta.BrowserVersion))
			shouldWrite = true
		}

		if shouldWrite {
			if err := writeJSONFile(filepath.Join(fingerprintsDir, target+".json"), newFP); err != nil {
				return nil, err
			}
			res.Changed = true
			res.ChangedCount++
		}

		entry := MergeReportEntry{
			Target:         target,
			Browser:        newFP.Meta.Browser,
			BrowserVersion: newFP.Meta.BrowserVersion,
			OS:             newFP.Meta.OS,
			Arch:           newFP.Meta.Arch,
			Status:         status,
			Reason:         reason,
			NewHash:        newFP.FingerprintHash,
			JA4:            newFP.JA4,
			UTLSStrictOK:   newFP.UTLS.StrictOK,
			UTLSBluntOK:    newFP.UTLS.BluntOK,
			Shuffled:       newFP.ExtensionOrderShuffled,
		}
		if hasOld {
			entry.OldVersion = oldFP.Meta.BrowserVersion
			entry.OldHash = oldFP.FingerprintHash
		}
		res.Entries = append(res.Entries, entry)
	}

	// Merge chromium_root_store.json if incoming or existing exists.
	rootStorePath := filepath.Join(fingerprintsDir, "chromium_root_store.json")
	var oldRoot *ChromiumRootStore
	if data, err := os.ReadFile(rootStorePath); err == nil {
		var s ChromiumRootStore
		if err := json.Unmarshal(data, &s); err == nil {
			oldRoot = &s
		}
	}

	if incomingRootStore != nil {
		res.RootStore = incomingRootStore
		writeRoot := false
		if oldRoot == nil {
			res.RootStoreStatus = "added"
			writeRoot = true
		} else if force {
			res.RootStoreStatus = "updated (force)"
			writeRoot = true
		} else if incomingRootStore.ContentHash != oldRoot.ContentHash {
			res.RootStoreStatus = "updated (IDs changed)"
			writeRoot = true
		} else if incomingRootStore.VersionMajor != oldRoot.VersionMajor {
			res.RootStoreStatus = fmt.Sprintf("updated (version_major %d -> %d)", oldRoot.VersionMajor, incomingRootStore.VersionMajor)
			writeRoot = true
		} else {
			res.RootStoreStatus = "unchanged"
		}
		if writeRoot {
			if err := writeJSONFile(rootStorePath, incomingRootStore); err != nil {
				return nil, err
			}
			res.Changed = true
			res.ChangedCount++
		}
	} else if oldRoot != nil {
		res.RootStore = oldRoot
		res.RootStoreStatus = "retained"
	}

	res.SummaryMarkdown = RenderSummaryMarkdown(res.Entries, res.RootStore, res.RootStoreStatus)

	summaryPath := filepath.Join(fingerprintsDir, "SUMMARY.md")
	_, statErr := os.Stat(summaryPath)
	if res.Changed || os.IsNotExist(statErr) {
		if len(res.Entries) > 0 || res.RootStore != nil {
			if err := writeTextFile(summaryPath, res.SummaryMarkdown); err != nil {
				return nil, err
			}
		}
	}

	return res, nil
}

func runMergeCmd(args []string) error {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	inputDir := fs.String("input-dir", "", "directory containing captured */canonical.json and optional chromium_root_store.json")
	fingerprintsDir := fs.String("fingerprints-dir", "fingerprints", "tracked canonical fingerprints directory")
	force := fs.Bool("force", false, "force updating canonical files even when fingerprint hash matches")
	summaryOut := fs.String("summary-out", "", "optional path to write summary markdown")
	prBodyOut := fs.String("pr-body-out", "", "optional path to write PR body markdown")
	githubOutput := fs.String("github-output", "", "optional path to append GITHUB_OUTPUT key=value pairs")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputDir == "" {
		return errors.New("-input-dir is required")
	}

	res, err := mergeFingerprints(*inputDir, *fingerprintsDir, *force)
	if err != nil {
		return err
	}

	if *summaryOut != "" {
		if err := writeTextFile(*summaryOut, res.SummaryMarkdown); err != nil {
			return err
		}
	}
	if *prBodyOut != "" {
		body := "Automated browser TLS fingerprint capture update.\n\n" + res.SummaryMarkdown
		if err := writeTextFile(*prBodyOut, body); err != nil {
			return err
		}
	}
	if *githubOutput != "" {
		f, err := os.OpenFile(*githubOutput, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(f, "changed=%v\nchanged_count=%d\n", res.Changed, res.ChangedCount)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}

	fmt.Printf("merge complete: changed=%v changed_count=%d targets=%d\n", res.Changed, res.ChangedCount, len(res.Entries))
	return nil
}
