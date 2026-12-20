package runner

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// FakeCommandRunner implements CommandRunner for testing.
type FakeCommandRunner struct {
	// Stub defines per-command behavior.
	// Key is command name + args joined.
	Stub  map[string]FakeResult
	Calls []string
}

type FakeResult struct {
	Output []byte
	Err    error
}

func (f *FakeCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	f.Calls = append(f.Calls, key)
	if f.Stub == nil {
		return nil, nil
	}
	r, ok := f.Stub[key]
	if !ok {
		return nil, errors.New("unexpected command: " + key)
	}
	return r.Output, r.Err
}

func TestFakeCommandRunner(t *testing.T) {
	f := &FakeCommandRunner{
		Stub: map[string]FakeResult{
			"go version": {Output: []byte("go version go1.21.0"), Err: nil},
		},
	}

	out, err := f.Run(context.Background(), "go", "version")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if string(out) != "go version go1.21.0" {
		t.Errorf("got %q, want %q", string(out), "go version go1.21.0")
	}
	if len(f.Calls) != 1 || f.Calls[0] != "go version" {
		t.Errorf("calls = %v, want [go version]", f.Calls)
	}
}

func TestOSCommandRunnerInterface(t *testing.T) {
	// Verify OSCommandRunner satisfies the interface at compile time.
	var _ CommandRunner = (*OSCommandRunner)(nil)
}

func TestNewOSCommandRunnerRunsCommandSuccessfully(t *testing.T) {
	r := NewOSCommandRunner()
	out, err := r.Run(context.Background(), "sh", "-c", "printf hello")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != "hello" {
		t.Errorf("output = %q, want hello", out)
	}
}

func TestOSCommandRunnerWrapsExitErrorWithStderr(t *testing.T) {
	r := NewOSCommandRunner()
	_, err := r.Run(context.Background(), "sh", "-c", "echo 'boom happened' >&2; exit 7")
	if err == nil {
		t.Fatal("expected error for non-zero exit")
	}

	var runErr *RunError
	if !errors.As(err, &runErr) {
		t.Fatalf("error type = %T, want *RunError", err)
	}
	if runErr.ExitCode != 7 {
		t.Errorf("ExitCode = %d, want 7", runErr.ExitCode)
	}
	if strings.TrimSpace(runErr.Stderr) != "boom happened" {
		t.Errorf("Stderr = %q, want boom happened", runErr.Stderr)
	}
	if !strings.Contains(runErr.Error(), "boom happened") {
		t.Errorf("Error() = %q, want stderr content", runErr.Error())
	}
	if runErr.Unwrap() == nil {
		t.Error("Unwrap should expose the underlying cause")
	}
}

func TestOSCommandRunnerMissingBinaryReturnsPlainError(t *testing.T) {
	r := NewOSCommandRunner()
	_, err := r.Run(context.Background(), "/definitely/not/a/real/binary-xyz")
	if err == nil {
		t.Fatal("expected error for missing binary")
	}
	var runErr *RunError
	if errors.As(err, &runErr) {
		t.Errorf("missing binary should not be a RunError: %+v", runErr)
	}
}

func TestOSCommandRunnerHonorsContextCancellation(t *testing.T) {
	r := NewOSCommandRunner()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := r.Run(ctx, "sh", "-c", "sleep 5")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when context expires")
	}
	if elapsed > 2*time.Second {
		t.Errorf("command was not killed promptly, took %s", elapsed)
	}
}

func TestRunErrorFormatting(t *testing.T) {
	cause := errors.New("exit status 2")

	withStderr := &RunError{ExitCode: 2, Stderr: "bad things\n", Cause: cause}
	if withStderr.Error() != "bad things\n" {
		t.Errorf("Error() = %q", withStderr.Error())
	}
	if !errors.Is(withStderr, cause) {
		t.Error("errors.Is should match the wrapped cause")
	}

	withoutStderr := &RunError{ExitCode: 2, Cause: cause}
	if withoutStderr.Error() != "exit status 2" {
		t.Errorf("Error() fallback = %q", withoutStderr.Error())
	}
}
