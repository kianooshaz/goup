package updater

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kianooshaz/goup/internal/module"
)

// fakeRunner implements runner.CommandRunner for testing.
type fakeRunner struct {
	stub  map[string]fakeResult
	calls []string
}

type fakeResult struct {
	output []byte
	err    error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	f.calls = append(f.calls, key)
	if f.stub == nil {
		return nil, nil
	}
	r, ok := f.stub[key]
	if !ok {
		return nil, errors.New("unexpected command: " + key)
	}
	return r.output, r.err
}

func TestUpgrade_Success(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v1.1.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                                          {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/baz@v1.1.0":                                          {output: []byte(""), err: nil},
			"go -C /test mod tidy":                                                               {output: []byte(""), err: nil},
		},
	}

	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var results []Result
	var finalErr error
	for p := range progress {
		if p.Done {
			finalErr = p.Err
			break
		}
		results = append(results, p.Result)
	}

	if finalErr != nil {
		t.Errorf("unexpected error: %v", finalErr)
	}
	if len(results) != 2 {
		t.Errorf("expected 2 results, got %d", len(results))
	}
	for _, r := range results {
		if !r.Success {
			t.Errorf("expected success for %s, got error: %s", r.Path, r.Error)
		}
	}

	// Verify the correct commands were called.
	expectedCalls := []string{
		"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v1.1.0",
		"go -C /test get github.com/foo/bar@v2.0.0",
		"go -C /test get github.com/foo/baz@v1.1.0",
		"go -C /test mod tidy",
	}
	for i, call := range fake.calls {
		if i >= len(expectedCalls) {
			t.Errorf("unexpected call: %s", call)
			continue
		}
		if call != expectedCalls[i] {
			t.Errorf("call %d = %q, want %q", i, call, expectedCalls[i])
		}
	}
}

func TestUpgrade_PartialFailure(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v9.9.9": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                                          {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/baz@v9.9.9":                                          {output: nil, err: errors.New("not found")},
			"go -C /test mod tidy":                                                               {output: []byte(""), err: nil},
		},
	}

	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v9.9.9"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var results []Result
	for p := range progress {
		if !p.Done {
			results = append(results, p.Result)
		}
	}

	if len(results) != 2 {
		t.Errorf("expected 2 results, got %d", len(results))
	}

	// First should succeed, second should fail.
	if !results[0].Success {
		t.Errorf("expected first to succeed, got error: %s", results[0].Error)
	}
	if results[1].Success {
		t.Errorf("expected second to fail, but it succeeded")
	}
}

func TestUpgrade_Cancellation(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v1.1.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                                          {output: []byte(""), err: nil},
		},
	}

	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}

	ctx, cancel := context.WithCancel(context.Background())
	progress := make(chan ProgressUpdate, 10)

	go func() {
		// Cancel before the second upgrade starts.
		cancel()
	}()

	go up.Upgrade(ctx, deps, progress)

	var results []Result
	for p := range progress {
		if !p.Done {
			results = append(results, p.Result)
		}
	}
}

func TestUpgrade_AllFailedSkipsTidy(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                {output: nil, err: errors.New("not found")},
		},
	}

	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)
	for range progress {
	}

	if len(fake.calls) != 2 {
		t.Errorf("calls = %v, want download and failed go get only (no tidy)", fake.calls)
	}
	for _, call := range fake.calls {
		if strings.Contains(call, "mod tidy") {
			t.Errorf("tidy must not run when nothing succeeded: %v", fake.calls)
		}
	}
}

func TestUpgrade_UsesUpdatePath(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/new/bar@v2.0.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/new/bar@v2.0.0":                {output: []byte(""), err: nil},
			"go -C /test mod tidy":                                     {output: []byte(""), err: nil},
		},
	}

	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/old/bar", UpdatePath: "github.com/new/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)
	for range progress {
	}

	if len(fake.calls) == 0 || fake.calls[0] != "go -C /test mod download -json github.com/new/bar@v2.0.0" {
		t.Errorf("first call = %v, want download on UpdatePath", fake.calls)
	}
	if len(fake.calls) < 2 || fake.calls[1] != "go -C /test get github.com/new/bar@v2.0.0" {
		t.Errorf("second call = %v, want go get on UpdatePath", fake.calls)
	}
}

func TestUpgrade_DownloadIsSingleConcurrentBatchCommand(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/a@v1.1.0 github.com/foo/b@v2.0.0 github.com/foo/c@v3.0.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/a@v1.1.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/b@v2.0.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/c@v3.0.0": {output: []byte(""), err: nil},
			"go -C /test mod tidy":                    {output: []byte(""), err: nil},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: "github.com/foo/b", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/c", CurrentVersion: "v1.0.0", LatestVersion: "v3.0.0"},
	}
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)
	for range progress {
	}

	downloadCalls := 0
	for _, call := range fake.calls {
		if strings.Contains(call, "mod download") {
			downloadCalls++
		}
	}
	if downloadCalls != 1 {
		t.Errorf("download calls = %d, want 1 batch command: %v", downloadCalls, fake.calls)
	}
	if len(fake.calls) != 5 {
		t.Errorf("calls = %v, want download + 3 gets + tidy", fake.calls)
	}
}

func TestUpgrade_DownloadFailureIsolatedPerModule(t *testing.T) {
	downloadOut := []byte(`{"Path":"github.com/foo/bar","Version":"v2.0.0"}` + "\n" +
		`{"Path":"github.com/foo/baz","Version":"v1.1.0","Error":"module lookup disabled by GOPROXY=off"}` + "\n")
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v1.1.0": {
				output: downloadOut,
				err:    errors.New("exit status 1"),
			},
			"go -C /test get github.com/foo/bar@v2.0.0": {output: []byte(""), err: nil},
			"go -C /test mod tidy":                      {output: []byte(""), err: nil},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var results []Result
	var final ProgressUpdate
	for p := range progress {
		if p.Done {
			final = p
		} else {
			results = append(results, p.Result)
		}
	}
	if final.Err != nil {
		t.Fatalf("unexpected final err: %v", final.Err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if !results[0].Success || results[0].Path != "github.com/foo/bar" {
		t.Errorf("first result = %+v, want success", results[0])
	}
	if results[1].Success || results[1].Path != "github.com/foo/baz" {
		t.Errorf("second result = %+v, want failure", results[1])
	}
	if !strings.Contains(results[1].Error, "failed to download github.com/foo/baz@v1.1.0") ||
		!strings.Contains(results[1].Error, "module lookup disabled") {
		t.Errorf("download error = %q", results[1].Error)
	}

	for _, call := range fake.calls {
		if strings.Contains(call, "get github.com/foo/baz") {
			t.Errorf("failed download must not be applied with go get: %v", fake.calls)
		}
	}
	if last := fake.calls[len(fake.calls)-1]; last != "go -C /test mod tidy" {
		t.Errorf("last call = %q, want tidy after the successful upgrade", last)
	}
}

func TestUpgrade_DownloadGlobalFailureSkipsGetsAndTidy(t *testing.T) {
	bootErr := errors.New("go: cannot find main module")
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/a@v1.1.0 github.com/foo/b@v1.1.0": {output: nil, err: bootErr},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: "github.com/foo/b", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var results []Result
	for p := range progress {
		if !p.Done {
			results = append(results, p.Result)
		}
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	for i, r := range results {
		if r.Success {
			t.Errorf("result[%d] should fail", i)
		}
		if !strings.Contains(r.Error, "failed to download") || !strings.Contains(r.Error, "cannot find main module") {
			t.Errorf("result[%d].Error = %q", i, r.Error)
		}
	}
	if len(fake.calls) != 1 {
		t.Errorf("calls = %v, want only the failed download batch", fake.calls)
	}
}

func TestUpgrade_DownloadMalformedOutputTreatedAsGlobalError(t *testing.T) {
	cmdErr := errors.New("exit status 1")
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/a@v1.1.0": {output: []byte("not json"), err: cmdErr},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)
	var result Result
	for p := range progress {
		if !p.Done {
			result = p.Result
		}
	}
	if result.Success || !strings.Contains(result.Error, "exit status 1") {
		t.Errorf("result = %+v, want command error propagated", result)
	}
}

func TestParseDownloadOutput(t *testing.T) {
	raw := []byte(`{"Path":"github.com/foo/a","Version":"v1.0.0","Error":""}
{"Path":"github.com/foo/b","Version":"v1.1.0","Error":"not found"}
{malformed`)
	res := parseDownloadOutput(raw)
	if len(res) != 2 {
		t.Fatalf("results = %+v, want 2 records before malformed tail", res)
	}
	if msg, ok := res[moduleVersionKey{"github.com/foo/a", "v1.0.0"}]; !ok || msg != "" {
		t.Errorf("success entry = %q ok=%v", msg, ok)
	}
	if msg := res[moduleVersionKey{"github.com/foo/b", "v1.1.0"}]; msg != "not found" {
		t.Errorf("error entry = %q, want not found", msg)
	}
}

func TestUpgrade_NoDependencies(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod tidy": {output: []byte(""), err: nil},
		},
	}

	up := NewUpdater(fake, "/test")
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), nil, progress)

	var results []Result
	var done ProgressUpdate
	for p := range progress {
		if p.Done {
			done = p
		} else {
			results = append(results, p.Result)
		}
	}

	if len(results) != 0 {
		t.Errorf("expected 0 results for empty deps, got %d", len(results))
	}
	if len(fake.calls) != 0 {
		t.Errorf("no commands should run for empty deps, got %v", fake.calls)
	}
	if !done.Done || done.Err != nil || done.Total != 0 || done.Completed != 0 {
		t.Errorf("final update = %+v", done)
	}
}

func TestUpgrade_ProgressFieldsAndSuccessResults(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v1.1.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                                          {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/baz@v1.1.0":                                          {output: []byte(""), err: nil},
			"go -C /test mod tidy":                                                               {output: []byte(""), err: nil},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var updates []ProgressUpdate
	for p := range progress {
		updates = append(updates, p)
	}
	if len(updates) != 3 {
		t.Fatalf("updates = %d, want 3 (2 results + done)", len(updates))
	}
	for i := 0; i < 2; i++ {
		p := updates[i]
		if p.Done {
			t.Errorf("update %d should not be Done", i)
		}
		if p.Completed != i+1 || p.Total != 2 {
			t.Errorf("update %d progress = %d/%d", i, p.Completed, p.Total)
		}
		if !p.Result.Success {
			t.Errorf("update %d result failed: %+v", i, p.Result)
		}
		if p.Result.Path != deps[i].Path || p.Result.OldVersion != deps[i].CurrentVersion || p.Result.NewVersion != deps[i].LatestVersion {
			t.Errorf("update %d result = %+v", i, p.Result)
		}
	}
	final := updates[2]
	if !final.Done || final.Err != nil || final.Completed != 2 || final.Total != 2 {
		t.Errorf("final = %+v", final)
	}
}

func TestUpgrade_TidyFailureReported(t *testing.T) {
	tidyErr := errors.New("tidy exploded")
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                {output: []byte(""), err: nil},
			"go -C /test mod tidy":                                     {output: nil, err: tidyErr},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
	}
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)

	var results []Result
	var final ProgressUpdate
	for p := range progress {
		if p.Done {
			final = p
		} else {
			results = append(results, p.Result)
		}
	}
	if len(results) != 1 || !results[0].Success {
		t.Fatalf("results = %+v", results)
	}
	if final.Err == nil || !errors.Is(final.Err, tidyErr) {
		t.Errorf("final Err = %v, want wrapped tidy error", final.Err)
	}
	if !strings.Contains(final.Err.Error(), "go mod tidy failed") {
		t.Errorf("final Err message = %q", final.Err.Error())
	}
}

func TestUpgrade_PartialFailureStillRunsTidy(t *testing.T) {
	fake := &fakeRunner{
		stub: map[string]fakeResult{
			"go -C /test mod download -json github.com/foo/bar@v2.0.0 github.com/foo/baz@v9.9.9": {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/bar@v2.0.0":                                          {output: []byte(""), err: nil},
			"go -C /test get github.com/foo/baz@v9.9.9":                                          {output: nil, err: errors.New("not found")},
			"go -C /test mod tidy":                                                               {output: []byte(""), err: nil},
		},
	}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v9.9.9"},
	}
	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(context.Background(), deps, progress)
	for range progress {
	}
	if len(fake.calls) == 0 || fake.calls[len(fake.calls)-1] != "go -C /test mod tidy" {
		t.Errorf("tidy should run when at least one upgrade succeeded, calls=%v", fake.calls)
	}
}

func TestUpgrade_CancelledBeforeStartReportsContextError(t *testing.T) {
	fake := &fakeRunner{stub: map[string]fakeResult{}}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	progress := make(chan ProgressUpdate, 10)
	go up.Upgrade(ctx, deps, progress)

	var final ProgressUpdate
	for p := range progress {
		if p.Done {
			final = p
		}
	}
	if !errors.Is(final.Err, context.Canceled) {
		t.Errorf("final Err = %v, want context.Canceled", final.Err)
	}
	if len(fake.calls) != 0 {
		t.Errorf("no commands should run after cancellation, got %v", fake.calls)
	}
}

func TestUpgrade_CancelledWithAbandonedChannelDoesNotBlock(t *testing.T) {
	fake := &fakeRunner{stub: map[string]fakeResult{}}
	up := NewUpdater(fake, "/test")
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Unbuffered channel with no reader: Upgrade must return promptly
	// because the context is already done.
	progress := make(chan ProgressUpdate)
	done := make(chan struct{})
	go func() {
		up.Upgrade(ctx, deps, progress)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Upgrade blocked while sending to an abandoned channel")
	}
}
