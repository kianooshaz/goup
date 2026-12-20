package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kianooshaz/goup/internal/runner"
	"github.com/kianooshaz/goup/internal/tui"
)

// TestSecurityModeMapping pins the flag-to-mode mapping. A regression here
// is silent — the flag parses, the UI opens, and the filter just never
// applies — so it is asserted explicitly.
func TestSecurityModeMapping(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want tui.SecurityMode
	}{
		{"default", Config{}, tui.SecurityOn},
		{"--security", Config{Security: true}, tui.SecurityOnly},
		{"--no-security", Config{NoSecurity: true}, tui.SecurityOff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := securityMode(&tt.cfg); got != tt.want {
				t.Errorf("securityMode(%+v) = %v, want %v", tt.cfg, got, tt.want)
			}
		})
	}
}

func TestParseFlagsSecurityModes(t *testing.T) {
	cfg, err := parseFlags([]string{"--security"})
	if err != nil {
		t.Fatalf("--security should parse: %v", err)
	}
	if got := securityMode(cfg); got != tui.SecurityOnly {
		t.Errorf("--security produced mode %v, want SecurityOnly", got)
	}

	cfg, err = parseFlags([]string{"--no-security"})
	if err != nil {
		t.Fatalf("--no-security should parse: %v", err)
	}
	if got := securityMode(cfg); got != tui.SecurityOff {
		t.Errorf("--no-security produced mode %v, want SecurityOff", got)
	}
}

func TestParseFlagsRejectsConflictingSecurityFlags(t *testing.T) {
	_, err := parseFlags([]string{"--security", "--no-security"})
	if err == nil {
		t.Fatal("--security with --no-security must be rejected")
	}
	if !strings.Contains(err.Error(), "cannot be combined") {
		t.Errorf("error = %v, want mention of conflict", err)
	}
}

func TestParseFlagsHelp(t *testing.T) {
	_, err := parseFlags([]string{"--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Errorf("--help should return flag.ErrHelp, got %v", err)
	}

	_, err = parseFlags([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h should return flag.ErrHelp, got %v", err)
	}
}

func TestParseFlagsAllValues(t *testing.T) {
	cfg, err := parseFlags([]string{"--indirect", "--dir", "/tmp/mod", "--version"})
	if err != nil {
		t.Fatalf("parseFlags failed: %v", err)
	}
	if !cfg.Indirect || cfg.Dir != "/tmp/mod" || !cfg.ShowVer {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.Security || cfg.NoSecurity || cfg.ShowHelp {
		t.Errorf("unexpected boolean defaults: %+v", cfg)
	}
}

func TestParseFlagsUnknownFlag(t *testing.T) {
	_, err := parseFlags([]string{"--does-not-exist"})
	if err == nil {
		t.Fatal("unknown flag must fail")
	}
	if errors.Is(err, flag.ErrHelp) {
		t.Error("unknown flag must not be treated as help")
	}
}

// --- Run() with injected environment ---

type fakeFileInfo struct {
	mode os.FileMode
}

func (f fakeFileInfo) Name() string       { return "stdin" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeStdin struct {
	info os.FileInfo
	err  error
}

func (f fakeStdin) Stat() (os.FileInfo, error) { return f.info, f.err }

type recordingRunner struct {
	calls chan []string
}

func (r *recordingRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	all := append([]string{name}, args...)
	select {
	case r.calls <- all:
	default:
	}
	return []byte(""), nil
}

func testEnv(t *testing.T) (env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	return env{
		stdin:     fakeStdin{info: fakeFileInfo{mode: os.ModeCharDevice | 0o600}},
		stdout:    &stdout,
		stderr:    &stderr,
		getwd:     func() (string, error) { return "", errors.New("not used") },
		newRunner: func() runner.CommandRunner { return &recordingRunner{calls: make(chan []string, 4)} },
		runTUI:    func(*tui.Model) error { return nil },
	}, &stdout, &stderr
}

func writeGoMod(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/go.mod", []byte("module example.com/test\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	return dir
}

func TestRunVersionPrintsAndReturnsZero(t *testing.T) {
	old := Version
	Version = "v9.9.9-test"
	defer func() { Version = old }()

	e, stdout, stderr := testEnv(t)
	if code := run([]string{"--version"}, e); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if stdout.String() != "goup v9.9.9-test\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr should be empty, got %q", stderr.String())
	}
}

func TestRunFlagErrorReturnsOne(t *testing.T) {
	e, _, stderr := testEnv(t)
	if code := run([]string{"--security", "--no-security"}, e); code != 1 {
		t.Errorf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "cannot be combined") {
		t.Errorf("stderr = %q, want conflict message", stderr.String())
	}
}

func TestRunGetwdError(t *testing.T) {
	e, _, stderr := testEnv(t)
	e.getwd = func() (string, error) { return "", errors.New("no cwd") }
	if code := run([]string{"--no-security"}, e); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "Unable to determine the current directory") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunMissingGoMod(t *testing.T) {
	e, _, stderr := testEnv(t)
	dir := t.TempDir()
	e.getwd = func() (string, error) { return dir, nil }
	if code := run([]string{"--no-security"}, e); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "No go.mod found") || !strings.Contains(stderr.String(), dir) {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunDirFlagUsesProvidedDirectory(t *testing.T) {
	e, _, stderr := testEnv(t)
	dir := writeGoMod(t)
	if code := run([]string{"--no-security", "--dir", dir}, e); code != 0 {
		t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
}

func TestRunNonInteractiveStdin(t *testing.T) {
	e, _, stderr := testEnv(t)
	dir := writeGoMod(t)
	e.getwd = func() (string, error) { return dir, nil }
	e.stdin = fakeStdin{info: fakeFileInfo{mode: 0o644}} // regular file, not a terminal
	if code := run([]string{"--no-security"}, e); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "requires a terminal") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunStdinStatErrorTreatedAsNonInteractive(t *testing.T) {
	e, _, stderr := testEnv(t)
	dir := writeGoMod(t)
	e.getwd = func() (string, error) { return dir, nil }
	e.stdin = fakeStdin{err: errors.New("stat failed")}
	if code := run([]string{"--no-security"}, e); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "requires a terminal") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunTUIErrorReturnsOne(t *testing.T) {
	e, _, stderr := testEnv(t)
	dir := writeGoMod(t)
	e.getwd = func() (string, error) { return dir, nil }
	e.runTUI = func(*tui.Model) error { return errors.New("tty broke") }
	if code := run([]string{"--no-security"}, e); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "TUI error: tty broke") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunSuccessWiresPipelineAndUpdater(t *testing.T) {
	e, _, _ := testEnv(t)
	dir := writeGoMod(t)
	e.getwd = func() (string, error) { return dir, nil }
	rr := &recordingRunner{calls: make(chan []string, 4)}
	e.newRunner = func() runner.CommandRunner { return rr }

	var gotModel *tui.Model
	e.runTUI = func(m *tui.Model) error {
		gotModel = m
		return nil
	}
	if code := run([]string{"--no-security", "--indirect"}, e); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if gotModel == nil {
		t.Fatal("runTUI should receive a model")
	}

	select {
	case call := <-rr.calls:
		want := []string{"go", "-C", dir, "list", "-m", "-u", "-e", "-json", "all"}
		if len(call) != len(want) {
			t.Fatalf("call = %v, want %v", call, want)
		}
		for i := range want {
			if call[i] != want[i] {
				t.Errorf("call[%d] = %q, want %q", i, call[i], want[i])
			}
		}
	case <-time.After(time.Second):
		t.Fatal("pipeline never invoked the command runner")
	}
}

func TestRunWithSecurityEnabledAndNoDeps(t *testing.T) {
	e, _, _ := testEnv(t)
	dir := writeGoMod(t)
	e.getwd = func() (string, error) { return dir, nil }
	if code := run(nil, e); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
}

func captureStdio(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	defer func() {
		os.Stdout, os.Stderr = oldOut, oldErr
	}()

	code := fn()
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr

	var outBuf, errBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(rOut)
	_, _ = errBuf.ReadFrom(rErr)
	_ = rOut.Close()
	_ = rErr.Close()
	return code, outBuf.String(), errBuf.String()
}

func TestPublicRunHelpAndVersion(t *testing.T) {
	old := Version
	Version = "v1.2.3"
	defer func() { Version = old }()

	code, stdout, _ := captureStdio(t, func() int { return Run([]string{"--version"}) })
	if code != 0 || stdout != "goup v1.2.3\n" {
		t.Errorf("Run(--version) = code %d stdout %q", code, stdout)
	}

	code, _, stderr := captureStdio(t, func() int { return Run([]string{"--help"}) })
	if code != 0 {
		t.Errorf("Run(--help) code = %d, want 0", code)
	}
	if !strings.Contains(stderr, "Usage:") || !strings.Contains(stderr, "goup [flags]") {
		t.Errorf("Run(--help) stderr = %q", stderr)
	}

	code, _, stderr = captureStdio(t, func() int { return Run([]string{"--invalid-flag"}) })
	if code != 1 {
		t.Errorf("Run(--invalid-flag) code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "flag provided but not defined") {
		t.Errorf("Run(--invalid-flag) stderr = %q", stderr)
	}
}
