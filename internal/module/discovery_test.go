package module

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseGoListOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []GoListModule
		// wantSkipped is the number of skip records a malformed record
		// produces; the parser records the problem instead of failing.
		wantSkipped int
	}{
		{
			name: "single module with update",
			input: `{"path":"github.com/foo/bar","version":"v1.0.0","indirect":false,"main":false,"update":{"path":"github.com/foo/bar","version":"v1.2.0"}}
`,
			want: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/bar", Version: "v1.2.0"},
				},
			},
		},
		{
			name: "multiple modules",
			input: `{"path":"github.com/foo/bar","version":"v1.0.0","indirect":false,"main":false,"update":{"path":"github.com/foo/bar","version":"v1.2.0"}}
{"path":"github.com/foo/baz","version":"v2.0.0","indirect":true,"main":false}
{"path":"example.com/main","version":"v0.0.0","indirect":false,"main":true}
`,
			want: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/bar", Version: "v1.2.0"},
				},
				{
					Path:     "github.com/foo/baz",
					Version:  "v2.0.0",
					Indirect: true,
					Main:     false,
					Update:   nil,
				},
				{
					Path:     "example.com/main",
					Version:  "v0.0.0",
					Indirect: false,
					Main:     true,
					Update:   nil,
				},
			},
		},
		{
			name: "module with no update field",
			input: `{"path":"github.com/foo/bar","version":"v1.0.0","indirect":false,"main":false}
`,
			want: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update:   nil,
				},
			},
		},
		{
			name:        "empty input",
			input:       ``,
			want:        nil,
			wantSkipped: 0,
		},
		{
			// A malformed record must not abort the parse: earlier modules
			// survive and the damage is reported as a skip.
			name: "malformed record after a good one",
			input: `{"path":"github.com/foo/bar","version":"v1.0.0"}
{not json`,
			want: []GoListModule{
				{Path: "github.com/foo/bar", Version: "v1.0.0"},
			},
			wantSkipped: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, skipped := parseGoListOutput([]byte(tt.input))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseGoListOutput() = %+v, want %+v", got, tt.want)
			}
			if len(skipped) != tt.wantSkipped {
				t.Errorf("parseGoListOutput() skipped %d records, want %d: %+v",
					len(skipped), tt.wantSkipped, skipped)
			}
		})
	}
}

func TestConvertToDependenciesReplaceAndUpdatePath(t *testing.T) {
	modules := []GoListModule{
		{
			Path:     "github.com/old/bar",
			Version:  "v1.0.0",
			Indirect: false,
			Update: &struct {
				Path    string `json:"path"`
				Version string `json:"version"`
			}{Path: "github.com/new/bar", Version: "v2.0.0"},
			Replace: &struct {
				Path    string `json:"path"`
				Version string `json:"version"`
			}{Path: "github.com/old/bar", Version: "v1.0.0"},
		},
		{
			Path:     "github.com/foo/moved",
			Version:  "v1.0.0",
			Indirect: false,
			Update: &struct {
				Path    string `json:"path"`
				Version string `json:"version"`
			}{Path: "github.com/foo/moved/v2", Version: "v2.0.0"},
		},
	}

	deps, skipped := convertToDependencies(modules, false)
	if len(skipped) != 1 || skipped[0].Path != "github.com/old/bar" {
		t.Fatalf("replaced module should be skipped, got skipped=%+v deps=%+v", skipped, deps)
	}
	if len(deps) != 1 {
		t.Fatalf("expected 1 dependency, got %+v", deps)
	}
	if deps[0].UpdatePath != "github.com/foo/moved/v2" || deps[0].TargetPath() != "github.com/foo/moved/v2" {
		t.Errorf("UpdatePath not preserved: %+v", deps[0])
	}
}

func TestConvertToDependenciesErrorWithoutMessage(t *testing.T) {
	modules := []GoListModule{{
		Path: "github.com/foo/broken",
		Error: &struct {
			Err string `json:"Err"`
		}{},
	}}
	_, skipped := convertToDependencies(modules, false)
	if len(skipped) != 1 {
		t.Fatalf("expected 1 skip, got %+v", skipped)
	}
	if skipped[0].Reason == nil || skipped[0].Reason.Error() != "failed to load module information" {
		t.Errorf("reason = %v, want default reason", skipped[0].Reason)
	}
}

func TestConvertToDependenciesIndirectLoadErrorHonorsFilter(t *testing.T) {
	modules := []GoListModule{{
		Path:     "github.com/foo/broken-indirect",
		Indirect: true,
		Error: &struct {
			Err string `json:"Err"`
		}{Err: "boom"},
	}}
	_, skipped := convertToDependencies(modules, false)
	if len(skipped) != 0 {
		t.Errorf("indirect load error must be omitted without --indirect, got %+v", skipped)
	}
	_, skipped = convertToDependencies(modules, true)
	if len(skipped) != 1 {
		t.Errorf("indirect load error must be reported with --indirect, got %+v", skipped)
	}
}

func TestConvertToDependenciesReplaceWithoutUpdateNotReported(t *testing.T) {
	modules := []GoListModule{{
		Path:    "github.com/foo/replaced",
		Version: "v1.0.0",
		Replace: &struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		}{Path: "../local"},
	}}
	deps, skipped := convertToDependencies(modules, false)
	if len(deps) != 0 || len(skipped) != 0 {
		t.Errorf("replaced module without update should be omitted silently, deps=%+v skipped=%+v", deps, skipped)
	}
}

func TestConvertToDependenciesUpdatePathSamePathStaysEmpty(t *testing.T) {
	modules := []GoListModule{{
		Path:    "github.com/foo/bar",
		Version: "v1.0.0",
		Update: &struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		}{Path: "github.com/foo/bar", Version: "v1.1.0"},
	}}
	deps, _ := convertToDependencies(modules, false)
	if len(deps) != 1 || deps[0].UpdatePath != "" {
		t.Fatalf("same-path update should keep UpdatePath empty: %+v", deps)
	}
	if deps[0].TargetPath() != "github.com/foo/bar" {
		t.Errorf("TargetPath = %q", deps[0].TargetPath())
	}
}

// fakeDiscoveryRunner records calls and returns scripted output.
type fakeDiscoveryRunner struct {
	output []byte
	err    error
	calls  [][]string
	ctxs   []context.Context
}

func (f *fakeDiscoveryRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	f.ctxs = append(f.ctxs, ctx)
	return f.output, f.err
}

func TestDiscoverSuccessSortedFilteredAndRecorded(t *testing.T) {
	r := &fakeDiscoveryRunner{output: []byte(`{"path":"example.com/app","main":true}
{"path":"github.com/z/ind","version":"v1.0.0","indirect":true,"update":{"path":"github.com/z/ind","version":"v1.2.0"}}
{"path":"github.com/b/direct","version":"v1.0.0","update":{"path":"github.com/b/direct","version":"v1.1.0"}}
{"path":"github.com/a/direct","version":"v2.0.0","update":{"path":"github.com/a/direct","version":"v3.0.0"}}
{"path":"github.com/clean","version":"v1.0.0"}
{"path":"github.com/broken","error":{"Err":"cannot load"}}
`)}
	d := NewDiscoverer(r, "/work/dir")
	res, err := d.Discover(context.Background(), false)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	if len(r.calls) != 1 {
		t.Fatalf("expected one go list call, got %d", len(r.calls))
	}
	wantCall := []string{"go", "-C", "/work/dir", "list", "-m", "-u", "-e", "-json", "all"}
	if !reflect.DeepEqual(r.calls[0], wantCall) {
		t.Errorf("call = %v, want %v", r.calls[0], wantCall)
	}
	if len(r.ctxs) != 1 || r.ctxs[0] == nil {
		t.Error("context was not passed to the runner")
	}

	wantPaths := []string{"github.com/a/direct", "github.com/b/direct"}
	if len(res.Dependencies) != len(wantPaths) {
		t.Fatalf("deps = %+v, want %v", res.Dependencies, wantPaths)
	}
	for i, p := range wantPaths {
		if res.Dependencies[i].Path != p {
			t.Errorf("deps[%d].Path = %q, want %q", i, res.Dependencies[i].Path, p)
		}
	}
	if res.Dependencies[0].UpdateType != UpdateMajor || res.Dependencies[1].UpdateType != UpdateMinor {
		t.Errorf("update types = %v, %v", res.Dependencies[0].UpdateType, res.Dependencies[1].UpdateType)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Path != "github.com/broken" {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func TestDiscoverIncludeIndirect(t *testing.T) {
	r := &fakeDiscoveryRunner{output: []byte(`{"path":"github.com/z/ind","version":"v1.0.0","indirect":true,"update":{"path":"github.com/z/ind","version":"v1.2.0"}}
{"path":"github.com/a/direct","version":"v1.0.0","update":{"path":"github.com/a/direct","version":"v1.1.0"}}
`)}
	d := NewDiscoverer(r, "/work")
	res, err := d.Discover(context.Background(), true)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("expected direct and indirect, got %+v", res.Dependencies)
	}
	if res.Dependencies[0].Path != "github.com/a/direct" || res.Dependencies[1].Path != "github.com/z/ind" {
		t.Errorf("order = %q, %q", res.Dependencies[0].Path, res.Dependencies[1].Path)
	}
	if !res.Dependencies[1].Indirect {
		t.Error("indirect flag should be preserved on dependency")
	}
}

func TestDiscoverFatalRunnerError(t *testing.T) {
	boom := errors.New("go missing")
	d := NewDiscoverer(&fakeDiscoveryRunner{err: boom}, "/work")
	res, err := d.Discover(context.Background(), false)
	if err == nil {
		t.Fatal("expected fatal error")
	}
	if res != nil {
		t.Errorf("result should be nil on fatal error, got %+v", res)
	}
	if !errors.Is(err, boom) {
		t.Errorf("error should wrap runner error, got %v", err)
	}
	if !strings.Contains(err.Error(), "failed to discover Go dependencies") {
		t.Errorf("error message = %q", err.Error())
	}
}

func TestDiscoverEmptyOutput(t *testing.T) {
	d := NewDiscoverer(&fakeDiscoveryRunner{output: []byte("   \n\t")}, "/work")
	res, err := d.Discover(context.Background(), false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res == nil || len(res.Dependencies) != 0 || len(res.Skipped) != 0 {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestDiscoverMalformedRecordKeepsEarlierAndReportsSkip(t *testing.T) {
	r := &fakeDiscoveryRunner{output: []byte(`{"path":"github.com/ok","version":"v1.0.0","update":{"path":"github.com/ok","version":"v1.1.0"}}
{broken`)}
	d := NewDiscoverer(r, "/work")
	res, err := d.Discover(context.Background(), false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Dependencies) != 1 || len(res.Skipped) != 1 {
		t.Fatalf("deps=%+v skipped=%+v", res.Dependencies, res.Skipped)
	}
	if res.Skipped[0].Path != "(unknown module)" {
		t.Errorf("skip path = %q", res.Skipped[0].Path)
	}
	if !strings.Contains(res.Skipped[0].Reason.Error(), "malformed module information") {
		t.Errorf("skip reason = %v", res.Skipped[0].Reason)
	}
}

func TestParseGoListOutputIgnoresWhitespace(t *testing.T) {
	data := []byte("\n\n  {\"path\":\"github.com/a\",\"version\":\"v1.0.0\"}  \n\n")
	mods, skipped := parseGoListOutput(data)
	if len(mods) != 1 || len(skipped) != 0 {
		t.Fatalf("mods=%+v skipped=%+v", mods, skipped)
	}
	if mods[0].Path != "github.com/a" {
		t.Errorf("path = %q", mods[0].Path)
	}
}

func TestConvertToDependencies(t *testing.T) {
	tests := []struct {
		name            string
		modules         []GoListModule
		includeIndirect bool
		want            []Dependency
		wantSkipped     []SkippedDependency
	}{
		{
			name: "direct only, exclude indirect",
			modules: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/bar", Version: "v2.0.0"},
				},
				{
					Path:     "github.com/foo/baz",
					Version:  "v1.0.0",
					Indirect: true,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/baz", Version: "v2.0.0"},
				},
			},
			includeIndirect: false,
			want: []Dependency{
				{
					Path:           "github.com/foo/bar",
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v2.0.0",
					Indirect:       false,
					UpdateType:     UpdateMajor,
				},
			},
		},
		{
			name: "include indirect",
			modules: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/bar", Version: "v2.0.0"},
				},
				{
					Path:     "github.com/foo/baz",
					Version:  "v1.0.0",
					Indirect: true,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/baz", Version: "v1.1.0"},
				},
			},
			includeIndirect: true,
			want: []Dependency{
				{
					Path:           "github.com/foo/bar",
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v2.0.0",
					Indirect:       false,
					UpdateType:     UpdateMajor,
				},
				{
					Path:           "github.com/foo/baz",
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v1.1.0",
					Indirect:       true,
					UpdateType:     UpdateMinor,
				},
			},
		},
		{
			name: "skip main module",
			modules: []GoListModule{
				{
					Path:     "example.com/main",
					Version:  "v0.0.0",
					Indirect: false,
					Main:     true,
					Update:   nil,
				},
			},
			includeIndirect: false,
			want:            nil,
		},
		{
			name: "skip modules without updates",
			modules: []GoListModule{
				{
					Path:     "github.com/foo/bar",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update:   nil,
				},
			},
			includeIndirect: false,
			want:            nil,
		},
		{
			// A module go could not load (reported because of -e) becomes a
			// skip record carrying go's own message, while healthy modules
			// are still converted.
			name: "load error becomes a skip",
			modules: []GoListModule{
				{
					Path:     "github.com/foo/broken",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Error: &struct {
						Err string `json:"Err"`
					}{Err: "cannot find module providing package"},
				},
				{
					Path:     "github.com/foo/ok",
					Version:  "v1.0.0",
					Indirect: false,
					Main:     false,
					Update: &struct {
						Path    string `json:"path"`
						Version string `json:"version"`
					}{Path: "github.com/foo/ok", Version: "v1.1.0"},
				},
			},
			includeIndirect: false,
			want: []Dependency{
				{
					Path:           "github.com/foo/ok",
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v1.1.0",
					Indirect:       false,
					UpdateType:     UpdateMinor,
				},
			},
			wantSkipped: []SkippedDependency{
				{Path: "github.com/foo/broken", Reason: errors.New("cannot find module providing package")},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, skipped := convertToDependencies(tt.modules, tt.includeIndirect)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("convertToDependencies() = %+v, want %+v", got, tt.want)
			}
			if len(skipped) != len(tt.wantSkipped) {
				t.Fatalf("skipped = %+v, want %+v", skipped, tt.wantSkipped)
			}
			for i, want := range tt.wantSkipped {
				if skipped[i].Path != want.Path {
					t.Errorf("skipped[%d].Path = %q, want %q", i, skipped[i].Path, want.Path)
				}
				if skipped[i].Reason == nil || skipped[i].Reason.Error() != want.Reason.Error() {
					t.Errorf("skipped[%d].Reason = %v, want %v", i, skipped[i].Reason, want.Reason)
				}
			}
		})
	}
}
