package integration_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/pipeline"
	"github.com/kianooshaz/goup/internal/runner"
	"github.com/kianooshaz/goup/internal/security"
	"github.com/kianooshaz/goup/internal/updater"
)

type moduleVersion struct {
	version string
	gomod   string
	files   map[string]string
}

// testProxy is a local GOPROXY server plus concurrency counters for the
// slow (zip) download requests.
type testProxy struct {
	server        *httptest.Server
	activeZips    atomic.Int32
	maxConcurrent atomic.Int32
}

// buildProxy serves a minimal GOPROXY-compatible module proxy for the
// modules in mods. A non-zero zipDelay slows zip responses so tests can
// observe concurrent downloads.
func buildProxy(t *testing.T, mods map[string][]moduleVersion, zipDelay time.Duration) *testProxy {
	t.Helper()

	zipCache := make(map[string][]byte)
	modFiles := make(map[string]string)
	latest := make(map[string]string)
	for mod, versions := range mods {
		for _, v := range versions {
			key := mod + "@" + v.version
			modFiles[key+".mod"] = v.gomod
			zipCache[key+".zip"] = buildModuleZip(t, mod, v)
			if latest[mod] == "" {
				latest[mod] = v.version
			}
		}
	}

	writeInfo := func(w http.ResponseWriter, version string) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Version":%q,"Time":"2024-01-01T00:00:00Z"}`, version)
	}

	tp := &testProxy{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")

		if mod, ok := strings.CutSuffix(path, "/@latest"); ok {
			versions := mods[mod]
			if len(versions) == 0 {
				http.NotFound(w, r)
				return
			}
			writeInfo(w, versions[len(versions)-1].version)
			return
		}

		idx := strings.Index(path, "/@v/")
		if idx < 0 {
			http.NotFound(w, r)
			return
		}
		mod := path[:idx]
		file := path[idx+len("/@v/"):]
		if len(mods[mod]) == 0 {
			http.NotFound(w, r)
			return
		}

		if file == "list" {
			var b strings.Builder
			for _, v := range mods[mod] {
				b.WriteString(v.version + "\n")
			}
			_, _ = w.Write([]byte(b.String()))
			return
		}

		switch {
		case strings.HasSuffix(file, ".info"):
			version := strings.TrimSuffix(file, ".info")
			writeInfo(w, version)
		case strings.HasSuffix(file, ".mod"):
			version := strings.TrimSuffix(file, ".mod")
			data, ok := modFiles[mod+"@"+version+".mod"]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(data))
		case strings.HasSuffix(file, ".zip"):
			version := strings.TrimSuffix(file, ".zip")
			data, ok := zipCache[mod+"@"+version+".zip"]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if zipDelay > 0 {
				cur := tp.activeZips.Add(1)
				for {
					max := tp.maxConcurrent.Load()
					if cur <= max || tp.maxConcurrent.CompareAndSwap(max, cur) {
						break
					}
				}
				time.Sleep(zipDelay)
				tp.activeZips.Add(-1)
			}
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	tp.server = srv
	return tp
}

func buildModuleZip(t *testing.T, mod string, v moduleVersion) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := mod + "@" + v.version + "/"

	files := map[string]string{"go.mod": v.gomod}
	for name, content := range v.files {
		files[name] = content
	}
	for name, content := range files {
		f, err := zw.Create(prefix + name)
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func runCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

// collectPipeline drains a pipeline event stream into its terminal outcome.
func collectPipeline(events <-chan pipeline.Event) (pipeline.Result, error) {
	var res pipeline.Result
	var runErr error
	for ev := range events {
		switch ev.Kind {
		case pipeline.EventResult:
			res = ev.Result
		case pipeline.EventError:
			runErr = ev.Err
		}
	}
	return res, runErr
}

func TestRealToolchainDiscoverPipelineAndUpgrade(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	const depMod = "example.com/dep"
	const otherMod = "example.com/other"

	proxy := buildProxy(t, map[string][]moduleVersion{
		depMod: {
			{
				version: "v1.0.0",
				gomod:   "module example.com/dep\n\ngo 1.20\n",
				files: map[string]string{
					"dep.go": "package dep\n\nfunc Hello() string { return \"dep-v1.0.0\" }\n",
				},
			},
			{
				version: "v1.1.0",
				gomod:   "module example.com/dep\n\ngo 1.20\n\nrequire example.com/other v1.0.0\n",
				files: map[string]string{
					"dep.go": "package dep\n\nimport _ \"example.com/other\"\n\nfunc Hello() string { return \"dep-v1.1.0\" }\n",
				},
			},
		},
		otherMod: {
			{
				version: "v1.0.0",
				gomod:   "module example.com/other\n\ngo 1.20\n",
				files:   map[string]string{"other.go": "package other\n\nfunc Name() string { return \"other-v1.0.0\" }\n"},
			},
			{
				version: "v1.1.0",
				gomod:   "module example.com/other\n\ngo 1.20\n",
				files:   map[string]string{"other.go": "package other\n\nfunc Name() string { return \"other-v1.1.0\" }\n"},
			},
		},
	}, 0)

	setupLocalGoEnv(t, proxy.server.URL)

	appDir := t.TempDir()
	writeFile(t, filepath.Join(appDir, "go.mod"), "module example.com/app\n\ngo 1.20\n\nrequire example.com/dep v1.0.0\n")
	writeFile(t, filepath.Join(appDir, "main.go"), `package main

import (
	"fmt"

	"example.com/dep"
)

func main() {
	fmt.Println(dep.Hello())
}
`)
	runCmd(t, appDir, "go", "mod", "tidy")

	// --- Discovery against the real go list command ---
	disc := module.NewDiscoverer(runner.NewOSCommandRunner(), appDir)
	discRes, err := disc.Discover(context.Background(), false)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(discRes.Skipped) != 0 {
		t.Fatalf("unexpected skipped modules: %+v", discRes.Skipped)
	}
	if len(discRes.Dependencies) != 1 {
		t.Fatalf("dependencies = %+v, want 1", discRes.Dependencies)
	}
	dep := discRes.Dependencies[0]
	if dep.Path != depMod || dep.CurrentVersion != "v1.0.0" || dep.LatestVersion != "v1.1.0" {
		t.Fatalf("discovered dependency = %+v", dep)
	}
	if dep.UpdateType != module.UpdateMinor {
		t.Errorf("UpdateType = %v, want UpdateMinor (v1.0.0 -> v1.1.0)", dep.UpdateType)
	}

	// --- Pipeline with real discovery + local OSV server + disk cache ---
	var osvHits atomic.Int32
	osvServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[{
			"id":"GO-2026-TEST-1",
			"summary":"test vulnerability in dep",
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{
				"package":{"name":"example.com/dep","ecosystem":"Go"},
				"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]
			}]
		}]}`))
	}))
	t.Cleanup(osvServer.Close)

	provider := security.NewOSVProviderWithClient(osvServer.Client(), osvServer.URL)
	cacheDir := t.TempDir()
	checker := security.NewChecker(provider, security.NewDiskCache(cacheDir))
	pipe := pipeline.New(disc, checker)

	res, runErr := collectPipeline(pipe.Run(context.Background(), pipeline.Options{SecurityOn: true}))
	if runErr != nil {
		t.Fatalf("pipeline error: %v", runErr)
	}
	if res.SecurityDisabled {
		t.Fatal("security should be enabled")
	}
	if len(res.Items) != 1 {
		t.Fatalf("pipeline items = %+v", res.Items)
	}
	item := res.Items[0]
	if item.Dependency.Path != depMod {
		t.Errorf("item path = %q", item.Dependency.Path)
	}
	if !item.Status.CheckedOK() {
		t.Fatalf("status not checked: %+v", item.Status)
	}
	if item.Status.Severity != security.SeverityCritical {
		t.Errorf("severity = %v, want CRITICAL", item.Status.Severity)
	}
	if len(item.Status.Vulnerabilities) != 1 {
		t.Fatalf("vulns = %+v", item.Status.Vulnerabilities)
	}
	v := item.Status.Vulnerabilities[0]
	if v.ID != "GO-2026-TEST-1" || v.FixedIn != "v1.1.0" {
		t.Errorf("vuln = %+v", v)
	}
	if item.Fix != security.FixResolved {
		t.Errorf("Fix = %v, want FixResolved", item.Fix)
	}
	if osvHits.Load() != 1 {
		t.Errorf("OSV hits = %d, want 1", osvHits.Load())
	}

	// A second run must be served from the disk cache without HTTP calls.
	if _, err := collectPipeline(pipe.Run(context.Background(), pipeline.Options{SecurityOn: true})); err != nil {
		t.Fatalf("second pipeline run failed: %v", err)
	}
	if osvHits.Load() != 1 {
		t.Errorf("OSV hits after cached run = %d, want 1", osvHits.Load())
	}

	// --- Real upgrade through go get + go mod tidy ---
	up := updater.NewUpdater(runner.NewOSCommandRunner(), appDir)
	progress := make(chan updater.ProgressUpdate, 10)
	go up.Upgrade(context.Background(), []module.Dependency{item.Dependency}, progress)

	var results []updater.Result
	var final updater.ProgressUpdate
	for p := range progress {
		if p.Done {
			final = p
		} else {
			results = append(results, p.Result)
		}
	}
	if final.Err != nil {
		t.Fatalf("upgrade error: %v", final.Err)
	}
	if len(results) != 1 || !results[0].Success {
		t.Fatalf("upgrade results = %+v", results)
	}

	gomodAfter, err := os.ReadFile(filepath.Join(appDir, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if !strings.Contains(string(gomodAfter), "example.com/dep v1.1.0") {
		t.Errorf("go.mod was not upgraded:\n%s", gomodAfter)
	}

	// go run uses the upgraded module from the local proxy.
	output := runCmd(t, appDir, "go", "run", ".")
	if strings.TrimSpace(output) != "dep-v1.1.0" {
		t.Errorf("go run output = %q, want dep-v1.1.0", output)
	}

	// --- Indirect dependency becomes visible after the upgrade ---
	direct, err := disc.Discover(context.Background(), false)
	if err != nil {
		t.Fatalf("Discover(false) failed: %v", err)
	}
	for _, d := range direct.Dependencies {
		if d.Path == otherMod {
			t.Errorf("indirect module must be excluded without --indirect: %+v", d)
		}
	}

	withIndirect, err := disc.Discover(context.Background(), true)
	if err != nil {
		t.Fatalf("Discover(true) failed: %v", err)
	}
	var foundOther *module.Dependency
	for i := range withIndirect.Dependencies {
		if withIndirect.Dependencies[i].Path == otherMod {
			foundOther = &withIndirect.Dependencies[i]
		}
	}
	if foundOther == nil {
		t.Fatalf("expected indirect dependency %s, got %+v", otherMod, withIndirect.Dependencies)
	}
	if !foundOther.Indirect || foundOther.CurrentVersion != "v1.0.0" || foundOther.LatestVersion != "v1.1.0" {
		t.Errorf("indirect dependency = %+v", foundOther)
	}
}

// setupLocalGoEnv isolates the real go toolchain and points it at a local
// proxy. The module cache is read-only, so a cleanup makes it writable
// before TempDir removal (cleanups run LIFO).
func setupLocalGoEnv(t *testing.T, proxyURL string) {
	t.Helper()
	home := t.TempDir()
	t.Cleanup(func() { makeWritable(home) })
	t.Setenv("HOME", home)
	t.Setenv("GOPATH", filepath.Join(home, "gopath"))
	t.Setenv("GOMODCACHE", filepath.Join(home, "modcache"))
	t.Setenv("GOCACHE", filepath.Join(home, "gocache"))
	t.Setenv("GOPROXY", proxyURL)
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOTELEMETRY", "off")
	t.Setenv("GOMAXPROCS", "4")
}

func TestRealToolchainConcurrentDownloads(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	const modA = "example.com/mod-a"
	const modB = "example.com/mod-b"
	versions := func(name string) map[string]string {
		return map[string]string{
			"v1.0.0": fmt.Sprintf("package %s\n\nfunc Version() string { return %q }\n", name, "v1.0.0"),
			"v1.1.0": fmt.Sprintf("package %s\n\nfunc Version() string { return %q }\n", name, "v1.1.0"),
		}
	}
	mods := map[string][]moduleVersion{}
	for _, mod := range []string{modA, modB} {
		files := versions("m")
		for _, v := range []string{"v1.0.0", "v1.1.0"} {
			mods[mod] = append(mods[mod], moduleVersion{
				version: v,
				gomod:   fmt.Sprintf("module %s\n\ngo 1.20\n", mod),
				files:   map[string]string{"mod.go": files[v]},
			})
		}
	}
	proxy := buildProxy(t, mods, 120*time.Millisecond)
	setupLocalGoEnv(t, proxy.server.URL)

	appDir := t.TempDir()
	writeFile(t, filepath.Join(appDir, "go.mod"), fmt.Sprintf(
		"module example.com/app\n\ngo 1.20\n\nrequire (\n\t%s v1.0.0\n\t%s v1.0.0\n)\n", modA, modB))
	writeFile(t, filepath.Join(appDir, "main.go"), fmt.Sprintf(`package main

import (
	"fmt"

	a %q
	b %q
)

func main() {
	fmt.Println(a.Version(), b.Version())
}
`, modA, modB))
	runCmd(t, appDir, "go", "mod", "tidy")

	// Reset concurrency stats after the initial tidy downloads.
	proxy.maxConcurrent.Store(0)

	up := updater.NewUpdater(runner.NewOSCommandRunner(), appDir)
	deps := []module.Dependency{
		{Path: modA, CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: modB, CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	progress := make(chan updater.ProgressUpdate, 10)
	start := time.Now()
	go up.Upgrade(context.Background(), deps, progress)

	var results []updater.Result
	var final updater.ProgressUpdate
	for p := range progress {
		if p.Done {
			final = p
		} else {
			results = append(results, p.Result)
		}
	}
	elapsed := time.Since(start)

	if final.Err != nil {
		t.Fatalf("upgrade error: %v", final.Err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	for _, r := range results {
		if !r.Success {
			t.Errorf("upgrade result failed: %+v", r)
		}
	}

	// Both target zips were requested concurrently by the single
	// `go mod download -json ...` prefetch batch.
	if got := proxy.maxConcurrent.Load(); got < 2 {
		t.Errorf("max concurrent zip downloads = %d, want >= 2; elapsed=%s", got, elapsed)
	}

	gomodAfter, err := os.ReadFile(filepath.Join(appDir, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for _, mod := range []string{modA, modB} {
		if !strings.Contains(string(gomodAfter), mod+" v1.1.0") {
			t.Errorf("go.mod not upgraded for %s:\n%s", mod, gomodAfter)
		}
	}
	output := runCmd(t, appDir, "go", "run", ".")
	if strings.TrimSpace(output) != "v1.1.0 v1.1.0" {
		t.Errorf("go run output = %q, want v1.1.0 v1.1.0", output)
	}
}

func TestSecurityCheckerDiskCacheIntegration(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/query" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	provider := security.NewOSVProviderWithClient(srv.Client(), srv.URL)
	checker := security.NewChecker(provider, security.NewDiskCache(dir))
	reqs := []security.Request{
		{Module: "github.com/foo/a", Version: "v1.0.0"},
		{Module: "github.com/foo/b", Version: "v1.0.0"},
	}

	first := checker.CheckAll(context.Background(), reqs)
	for i, s := range first {
		if !s.CheckedOK() {
			t.Fatalf("status[%d] = %+v", i, s)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("first pass hits = %d, want 2", hits.Load())
	}

	second := checker.CheckAll(context.Background(), reqs)
	for i, s := range second {
		if !s.CheckedOK() {
			t.Fatalf("cached status[%d] = %+v", i, s)
		}
	}
	if hits.Load() != 2 {
		t.Errorf("second pass hits = %d, want 2 (all cached)", hits.Load())
	}

	// A fresh checker over the same directory must also see the cache.
	fresh := security.NewChecker(provider, security.NewDiskCache(dir))
	third := fresh.CheckAll(context.Background(), reqs)
	if len(third) != 2 || hits.Load() != 2 {
		t.Errorf("fresh checker hits = %d, statuses = %+v", hits.Load(), third)
	}
}

func TestBuiltCLIBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "goup")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/goup")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	// --version
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("goup --version failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "goup dev" {
		t.Errorf("--version output = %q, want goup dev", out)
	}

	// --help
	cmd = exec.Command(bin, "--help")
	helpOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("goup --help failed: %v\n%s", err, helpOut)
	}
	if !strings.Contains(string(helpOut), "Usage:") || !strings.Contains(string(helpOut), "--security") {
		t.Errorf("--help output = %q", helpOut)
	}

	// Missing go.mod is reported before TUI startup.
	emptyDir := t.TempDir()
	cmd = exec.Command(bin, "--dir", emptyDir)
	missingOut, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for missing go.mod, output=%q", missingOut)
	}
	if !strings.Contains(string(missingOut), "No go.mod found") {
		t.Errorf("missing go.mod output = %q", missingOut)
	}

	// Conflicting security flags are rejected.
	cmd = exec.Command(bin, "--security", "--no-security")
	conflictOut, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for conflicting flags, output=%q", conflictOut)
	}
	if !strings.Contains(string(conflictOut), "cannot be combined") {
		t.Errorf("conflict output = %q", conflictOut)
	}

	// Valid module with non-interactive stdin fails with a clear terminal error.
	modDir := t.TempDir()
	writeFile(t, filepath.Join(modDir, "go.mod"), "module example.com/app\n\ngo 1.20\n")
	cmd = exec.Command(bin, "--dir", modDir, "--no-security")
	cmd.Stdin = strings.NewReader("")
	nonTTYOut, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for non-interactive stdin, output=%q", nonTTYOut)
	}
	if !strings.Contains(string(nonTTYOut), "Interactive mode requires a terminal") {
		t.Errorf("non-interactive output = %q", nonTTYOut)
	}
}

func TestPipelineDeadlineConstantIsReasonable(t *testing.T) {
	if pipeline.Deadline <= 0 || pipeline.Deadline > 30*time.Minute {
		t.Errorf("pipeline.Deadline = %v", pipeline.Deadline)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// makeWritable restores owner write/execute permissions under root so a
// read-only module cache can be removed during test cleanup.
func makeWritable(root string) {
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(path, 0o755)
		} else {
			_ = os.Chmod(path, 0o644)
		}
		return nil
	})
}
