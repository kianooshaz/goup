package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kianooshaz/goup/internal/module"
)

func TestSeverityStringAndRank(t *testing.T) {
	labels := map[Severity]string{
		SeverityUnknown:  "UNKNOWN",
		SeverityNone:     "NO KNOWN ISSUES",
		SeverityLow:      "LOW",
		SeverityMedium:   "MEDIUM",
		SeverityHigh:     "HIGH",
		SeverityCritical: "CRITICAL",
		Severity(99):     "UNKNOWN",
	}
	for sev, want := range labels {
		if got := sev.String(); got != want {
			t.Errorf("Severity(%d).String() = %q, want %q", sev, got, want)
		}
	}

	if SeverityUnknown.Rank() != 0 {
		t.Errorf("Unknown rank = %d, want 0", SeverityUnknown.Rank())
	}
	if SeverityNone.Rank() != 1 {
		t.Errorf("None rank = %d, want 1", SeverityNone.Rank())
	}
	for i, sev := range []Severity{SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical} {
		if got := sev.Rank(); got != i+2 {
			t.Errorf("%v rank = %d, want %d", sev, got, i+2)
		}
	}
}

func TestReachabilityString(t *testing.T) {
	tests := map[Reachability]string{
		ReachabilityUnknown:        "unknown",
		ReachabilityReachable:      "reachable",
		ReachabilityDependencyOnly: "dependency-only",
		Reachability(99):           "unknown",
	}
	for r, want := range tests {
		if got := r.String(); got != want {
			t.Errorf("Reachability(%d).String() = %q, want %q", r, got, want)
		}
	}
}

func TestFixAssessmentString(t *testing.T) {
	tests := map[FixAssessment]string{
		FixUnknown:       "",
		FixResolved:      "Upgrade fixes security issue",
		FixPartial:       "Upgrade does not fully fix vulnerability",
		FixUnresolved:    "Upgrade does not fix vulnerability",
		FixNoneAvailable: "No fixed version available",
	}
	for f, want := range tests {
		if got := FixAssessmentString(f); got != want {
			t.Errorf("FixAssessmentString(%v) = %q, want %q", f, got, want)
		}
	}
}

func TestStatusCheckedOK(t *testing.T) {
	if !(Status{Checked: true}).CheckedOK() {
		t.Error("checked status with nil err should be OK")
	}
	if (Status{Checked: false}).CheckedOK() {
		t.Error("unchecked status must not be OK")
	}
	if (Status{Checked: true, Err: errors.New("x")}).CheckedOK() {
		t.Error("checked status with error must not be OK")
	}
}

func TestWorstSeverityEdgeCases(t *testing.T) {
	if got := worstSeverity(nil); got != SeverityNone {
		t.Errorf("empty = %v, want None", got)
	}
	if got := worstSeverity([]Vulnerability{{Severity: SeverityUnknown}}); got != SeverityUnknown {
		t.Errorf("single unknown = %v, want Unknown", got)
	}
	got := worstSeverity([]Vulnerability{
		{Severity: SeverityLow},
		{Severity: SeverityCritical},
		{Severity: SeverityMedium},
	})
	if got != SeverityCritical {
		t.Errorf("mixed = %v, want Critical", got)
	}
}

func TestAssessFixAdditionalCases(t *testing.T) {
	high := Vulnerability{ID: "H", Severity: SeverityHigh, FixedIn: "v1.4.5"}
	noFix := Vulnerability{ID: "N", Severity: SeverityMedium}

	tests := []struct {
		name    string
		current string
		target  string
		vulns   []Vulnerability
		want    FixAssessment
	}{
		{"resolved plus no-fix is partial", "v1.0.0", "v2.0.0", []Vulnerability{high, noFix}, FixPartial},
		{"unresolved plus no-fix is unresolved", "v1.0.0", "v1.4.4", []Vulnerability{high, noFix}, FixUnresolved},
		{"exact fixed version resolves", "v1.0.0", "v1.4.5", []Vulnerability{high}, FixResolved},
		{"only no-fix is none available", "v1.0.0", "v9.9.9", []Vulnerability{noFix}, FixNoneAvailable},
		{"invalid target conservative", "v1.0.0", "not-semver", []Vulnerability{high}, FixUnresolved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AssessFix(tt.current, tt.target, tt.vulns); got != tt.want {
				t.Errorf("AssessFix = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVersionAtOrAfterInvalid(t *testing.T) {
	cases := []struct {
		v, base string
		want    bool
	}{
		{"v1.0.0", "", false},
		{"", "v1.0.0", false},
		{"garbage", "v1.0.0", false},
		{"v1.0.0", "garbage", false},
		{"v2.0.0", "v1.9.9", true},
		{"v1.0.0-rc1", "v1.0.0", false},
	}
	for _, c := range cases {
		if got := versionAtOrAfter(c.v, c.base); got != c.want {
			t.Errorf("versionAtOrAfter(%q,%q) = %v, want %v", c.v, c.base, got, c.want)
		}
	}
}

// --- CVSS / severity mapping ---

func TestCVSSKnownVectorsAndInvalidInputs(t *testing.T) {
	valid := []struct {
		vector string
		score  float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
		{"CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", 3.8},
	}
	for _, tt := range valid {
		score, ok := cvssBaseScore(tt.vector)
		if !ok {
			t.Errorf("vector %q should parse", tt.vector)
			continue
		}
		if score != tt.score {
			t.Errorf("score(%q) = %v, want %v", tt.vector, score, tt.score)
		}
	}

	invalid := []string{
		"",
		"garbage",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:X/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:X/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:X/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",
	}
	for _, v := range invalid {
		if _, ok := cvssBaseScore(v); ok {
			t.Errorf("vector %q should be rejected", v)
		}
	}
}

func TestMin10AndRoundup(t *testing.T) {
	if min10(11) != 10 {
		t.Errorf("min10(11) = %v, want 10", min10(11))
	}
	if min10(9.5) != 9.5 {
		t.Errorf("min10(9.5) = %v", min10(9.5))
	}
	for in, want := range map[float64]float64{-1: 0, 0: 0, 10: 10, 9.99: 10, 1.11: 1.2} {
		if got := roundup(in); got != want {
			t.Errorf("roundup(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestNormalizeLabel(t *testing.T) {
	if got := normalizeLabel("  high "); got != "HIGH" {
		t.Errorf("normalizeLabel = %q", got)
	}
}

func TestFromCVSSBoundaries(t *testing.T) {
	m := SeverityMapping{}
	cases := []struct {
		score float64
		want  Severity
	}{
		{-1, SeverityUnknown},
		{0, SeverityUnknown},
		{0.1, SeverityLow},
		{3.9, SeverityLow},
		{4.0, SeverityMedium},
		{6.9, SeverityMedium},
		{7.0, SeverityHigh},
		{8.9, SeverityHigh},
		{9.0, SeverityCritical},
		{10.0, SeverityCritical},
		{10.1, SeverityCritical},
	}
	for _, c := range cases {
		if got := m.FromCVSS(c.score); got != c.want {
			t.Errorf("FromCVSS(%v) = %v, want %v", c.score, got, c.want)
		}
	}
}

func TestFromVendorStringCaseAndTrim(t *testing.T) {
	m := SeverityMapping{}
	cases := map[string]Severity{
		" critical ":    SeverityCritical,
		"Important":     SeverityHigh,
		"high":          SeverityHigh,
		"Moderate":      SeverityMedium,
		"medium":        SeverityMedium,
		"low":           SeverityLow,
		"none":          SeverityUnknown,
		"INFORMATIONAL": SeverityUnknown,
		"":              SeverityUnknown,
		"bogus":         SeverityUnknown,
	}
	for in, want := range cases {
		if got := m.FromVendorString(in); got != want {
			t.Errorf("FromVendorString(%q) = %v, want %v", in, got, want)
		}
	}
}

// --- Semver helpers ---

func TestCanonicalAndSemverCompare(t *testing.T) {
	if got := canonical(""); got != "" {
		t.Errorf("canonical empty = %q", got)
	}
	if got := canonical("v1.2.3"); got != "v1.2.3" {
		t.Errorf("canonical(v1.2.3) = %q", got)
	}
	if got := canonical("1.2.3"); got != "v1.2.3" {
		t.Errorf("canonical(1.2.3) = %q", got)
	}
	if got := canonical("nope"); got != "" {
		t.Errorf("canonical(nope) = %q", got)
	}

	if got := semverCompare("1.2.3", "v1.2.4"); got >= 0 {
		t.Errorf("semverCompare 1.2.3 < 1.2.4, got %d", got)
	}
	if got := semverCompare("v1.2.3", "1.2.3"); got != 0 {
		t.Errorf("semverCompare equal = %d", got)
	}
	if got := semverCompare("abc", "abd"); got >= 0 {
		t.Errorf("fallback string compare = %d, want <0", got)
	}
	if got := semverCompare("abd", "abc"); got <= 0 {
		t.Errorf("fallback reverse string compare = %d, want >0", got)
	}
	if got := semverCompare("same", "same"); got != 0 {
		t.Errorf("fallback equal = %d", got)
	}
}

func TestOSVProviderInvalidBaseURLError(t *testing.T) {
	p := NewOSVProviderWithClient(http.DefaultClient, "http://[::1")
	if _, err := p.Check(context.Background(), "github.com/foo/bar", "v1.0.0"); err == nil {
		t.Fatal("expected request creation error for invalid base URL")
	}
}

// --- Cache ---

func TestDefaultCachePath(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "xdg"))
	got := DefaultCachePath()
	if got == "" {
		t.Fatal("DefaultCachePath returned empty in test environment")
	}
	if !strings.HasSuffix(got, filepath.Join("goup", "vulndb")) {
		t.Errorf("DefaultCachePath = %q, want suffix goup/vulndb", got)
	}
}

func TestDiskCacheStringAndDisabled(t *testing.T) {
	var nilCache *DiskCache
	if got := nilCache.String(); got != "disabled" {
		t.Errorf("nil String() = %q", got)
	}
	if got := NewDiskCache("").String(); got != "disabled" {
		t.Errorf("empty dir String() = %q", got)
	}
	c := NewDiskCache("/tmp/cache")
	if got := c.String(); !strings.Contains(got, "dir=/tmp/cache") || !strings.Contains(got, "ttl=") {
		t.Errorf("String() = %q", got)
	}

	// Disabled cache is a no-op.
	disabled := NewDiskCache("")
	disabled.Get("github.com/foo/bar", "v1.0.0")
	disabled.Put("github.com/foo/bar", "v1.0.0", []Vulnerability{vulnHigh})
	if _, ok := disabled.Get("github.com/foo/bar", "v1.0.0"); ok {
		t.Error("disabled cache must never hit")
	}
}

func TestDiskCacheCorruptAndExpiredEntriesAreRemoved(t *testing.T) {
	dir := t.TempDir()
	c := NewDiskCache(dir)

	path := c.key("github.com/foo/bar", "v1.0.0")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt cache: %v", err)
	}
	if _, ok := c.Get("github.com/foo/bar", "v1.0.0"); ok {
		t.Fatal("corrupt entry must miss")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("corrupt entry should be removed, stat err=%v", err)
	}

	expired := NewDiskCacheWithTTL(dir, -time.Hour)
	expired.Put("github.com/foo/bar", "v1.0.0", []Vulnerability{vulnHigh})
	path = c.key("github.com/foo/bar", "v1.0.0")
	if _, ok := expired.Get("github.com/foo/bar", "v1.0.0"); ok {
		t.Fatal("expired entry must miss")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expired entry should be removed, stat err=%v", err)
	}
}

func TestDiskCachePutHandlesBadDirectory(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	c := NewDiskCache(blocker)
	c.Put("github.com/foo/bar", "v1.0.0", []Vulnerability{vulnHigh}) // must not panic
	if _, ok := c.Get("github.com/foo/bar", "v1.0.0"); ok {
		t.Error("cache under a file path must miss")
	}
}

func TestDiskCacheKeyIsStableAndUnique(t *testing.T) {
	dir := t.TempDir()
	c := NewDiskCache(dir)
	k1 := c.key("github.com/foo/bar", "v1.0.0")
	k2 := c.key("github.com/foo/bar", "v1.0.0")
	k3 := c.key("github.com/foo/bar", "v1.0.1")
	if k1 != k2 {
		t.Error("cache key must be deterministic")
	}
	if k1 == k3 {
		t.Error("different versions must have different cache keys")
	}
	if !strings.HasPrefix(k1, dir) || !strings.HasSuffix(k1, ".json") {
		t.Errorf("unexpected key path: %q", k1)
	}
}

func TestDiskCachePutRenameFailureCleansUpTemp(t *testing.T) {
	dir := t.TempDir()
	c := NewDiskCache(dir)
	// Occupy the target path with a non-empty directory so the final rename
	// fails; Put must ignore the error and remove its temp file.
	target := c.key("github.com/foo/bar", "v1.0.0")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	c.Put("github.com/foo/bar", "v1.0.0", []Vulnerability{vulnHigh})

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".goup-cache-") {
			t.Errorf("temp file left behind: %q", e.Name())
		}
	}
}

func TestDiskCacheCachesEmptyResult(t *testing.T) {
	c := NewDiskCache(t.TempDir())
	c.Put("github.com/foo/clean", "v1.0.0", nil)
	vulns, ok := c.Get("github.com/foo/clean", "v1.0.0")
	if !ok {
		t.Fatal("empty vulnerability slice should be a cache hit")
	}
	if len(vulns) != 0 {
		t.Errorf("vulns = %+v, want empty", vulns)
	}
}

// --- Checker ---

func TestCheckerTimeoutResolution(t *testing.T) {
	if got := (&Checker{}).timeout(); got != perModuleTimeout {
		t.Errorf("default timeout = %v, want %v", got, perModuleTimeout)
	}
	if got := (&Checker{PerModuleTimeout: 2 * time.Second}).timeout(); got != 2*time.Second {
		t.Errorf("explicit timeout = %v", got)
	}
	if got := (&Checker{PerModuleTimeout: -1}).timeout(); got != 0 {
		t.Errorf("disabled timeout = %v, want 0", got)
	}
}

func TestIsPrivateModuleMoreCases(t *testing.T) {
	cases := map[string]bool{
		"github.com/foo/bar": false,
		"gopkg.in/yaml.v3":   false,
		"/leading":           true,
		"single":             true,
		"":                   true,
		"example.com":        false,
	}
	for path, want := range cases {
		if got := IsPrivateModule(path); got != want {
			t.Errorf("IsPrivateModule(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestCheckerPrivateModuleStatusUsesSentinel(t *testing.T) {
	c := NewChecker(newFakeProvider(), nil)
	statuses := c.CheckAll(context.Background(), []Request{{Module: "corp/private", Version: "v1.0.0"}})
	if statuses[0].Checked {
		t.Error("private module must not be checked")
	}
	if !errors.Is(statuses[0].Err, ErrPrivateModule) {
		t.Errorf("err = %v, want ErrPrivateModule", statuses[0].Err)
	}
}

type slowCountingProvider struct {
	delay     time.Duration
	active    atomic.Int32
	maxActive atomic.Int32
	calls     atomic.Int32
}

func (p *slowCountingProvider) Check(ctx context.Context, module, version string) ([]Vulnerability, error) {
	p.calls.Add(1)
	cur := p.active.Add(1)
	for {
		max := p.maxActive.Load()
		if cur <= max || p.maxActive.CompareAndSwap(max, cur) {
			break
		}
	}
	defer p.active.Add(-1)
	select {
	case <-time.After(p.delay):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestCheckerBoundsConcurrency(t *testing.T) {
	p := &slowCountingProvider{delay: 10 * time.Millisecond}
	c := NewChecker(p, nil)
	reqs := make([]Request, 30)
	for i := range reqs {
		reqs[i] = Request{Module: "github.com/foo/mod" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Version: "v1.0.0"}
	}
	statuses := c.CheckAll(context.Background(), reqs)
	if len(statuses) != len(reqs) {
		t.Fatalf("statuses = %d, want %d", len(statuses), len(reqs))
	}
	for i, s := range statuses {
		if !s.CheckedOK() {
			t.Errorf("status %d not ok: %+v", i, s)
		}
	}
	if got := p.maxActive.Load(); got > 8 {
		t.Errorf("max concurrent checks = %d, want <= 8", got)
	}
	if got := p.maxActive.Load(); got < 2 {
		t.Errorf("max concurrent checks = %d, expected parallelism", got)
	}
}

func TestCheckerContextCancellationRecordsUnavailable(t *testing.T) {
	p := &slowCountingProvider{delay: 5 * time.Second}
	c := NewChecker(p, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	statuses := c.CheckAll(ctx, []Request{{Module: "github.com/foo/bar", Version: "v1.0.0"}})
	if statuses[0].Checked {
		t.Error("cancelled check must not be marked checked")
	}
	if !errors.Is(statuses[0].Err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", statuses[0].Err)
	}
}

type failOnceProvider struct {
	mu    sync.Mutex
	calls int
}

func (p *failOnceProvider) Check(_ context.Context, module, version string) ([]Vulnerability, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.calls == 1 {
		return nil, errors.New("transient")
	}
	return nil, nil
}

func TestCheckerDoesNotCacheFailures(t *testing.T) {
	p := &failOnceProvider{}
	cache := NewDiskCache(t.TempDir())
	c := NewChecker(p, cache)
	req := []Request{{Module: "github.com/foo/bar", Version: "v1.0.0"}}

	first := c.CheckAll(context.Background(), req)
	if first[0].CheckedOK() {
		t.Fatal("first check should fail")
	}
	second := c.CheckAll(context.Background(), req)
	if !second[0].CheckedOK() {
		t.Fatalf("second check should retry and succeed, got %+v", second[0])
	}
	if p.calls != 2 {
		t.Errorf("provider calls = %d, want 2 (failure must not be cached)", p.calls)
	}
}

// --- OSV provider and conversion ---

func TestNewOSVProviderDefaults(t *testing.T) {
	p := NewOSVProvider()
	if p.base != osvAPIBase {
		t.Errorf("base = %q, want %q", p.base, osvAPIBase)
	}
	if p.client == nil || p.client.Timeout != osvTimeout {
		t.Errorf("client/timeout not configured: %+v", p.client)
	}
	if osvTimeout != perModuleTimeout {
		t.Errorf("osvTimeout = %v, want perModuleTimeout %v", osvTimeout, perModuleTimeout)
	}
}

func TestOSVProviderRequestShape(t *testing.T) {
	var gotMethod, gotPath, gotContentType string
	p := fakeOSVServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		_, _ = w.Write([]byte(`{}`))
	})
	if _, err := p.Check(context.Background(), "github.com/foo/bar", "v1.2.3"); err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/query" {
		t.Errorf("request = %s %s, want POST /query", gotMethod, gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
}

func TestOSVProviderContextCancelled(t *testing.T) {
	started := make(chan struct{}, 1)
	p := fakeOSVServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		// Wait briefly for cancellation; the bounded wait keeps server
		// Close from blocking if the transport does not signal it.
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
		w.WriteHeader(http.StatusOK)
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	start := time.Now()
	if _, err := p.Check(ctx, "github.com/foo/bar", "v1.0.0"); err == nil {
		t.Fatal("expected context cancellation error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancelled request took %s", elapsed)
	}
}

func TestOSVProviderStatusError(t *testing.T) {
	p := fakeOSVServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	_, err := p.Check(context.Background(), "github.com/foo/bar", "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("err = %v, want status 502", err)
	}
}

func TestConvertVulnsSeverityAndURLFallbacks(t *testing.T) {
	osv := []osvVuln{
		{
			ID: "GHSA-aaaa-bbbb-cccc",
			Affected: []osvAffected{{
				Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
				Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.5.0"}}}},
			}},
		},
		{
			ID: "GO-2024-0001",
			Affected: []osvAffected{{
				Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
				Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.6.0"}}}},
			}},
			Severity: []osvSev{{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}},
		},
		{
			ID: "OTHER-1",
			Affected: []osvAffected{{
				Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
				Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.7.0"}}}},
			}},
		},
	}
	vulns := convertVulns(osv, "github.com/foo/bar", "v1.2.0")
	if len(vulns) != 3 {
		t.Fatalf("vulns = %+v", vulns)
	}
	if vulns[0].MoreInfoURL != "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" {
		t.Errorf("GHSA URL = %q", vulns[0].MoreInfoURL)
	}
	if vulns[1].MoreInfoURL != "https://pkg.go.dev/vuln/GO-2024-0001" {
		t.Errorf("GO URL = %q", vulns[1].MoreInfoURL)
	}
	if vulns[1].Severity != SeverityUnknown {
		t.Errorf("CVSS_V2 should not be guessed, severity = %v", vulns[1].Severity)
	}
	if vulns[2].MoreInfoURL != "" {
		t.Errorf("unknown ID URL = %q, want empty", vulns[2].MoreInfoURL)
	}
}

func TestConvertVulnsDatabaseSpecificSeverityFallback(t *testing.T) {
	v := osvVuln{
		ID: "GHSA-x",
		Severity: []osvSev{
			{Type: "CVSS_V3", Score: "invalid"},
		},
		DatabaseSpecific: &struct {
			Severity string `json:"severity"`
			URL      string `json:"url"`
		}{Severity: "HIGH", URL: "https://example.com/advisory"},
		Affected: []osvAffected{{
			Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0.0"}}}},
		}},
	}
	vulns := convertVulns([]osvVuln{v}, "github.com/foo/bar", "v1.0.0")
	if len(vulns) != 1 || vulns[0].Severity != SeverityHigh {
		t.Fatalf("severity = %+v, want HIGH fallback", vulns)
	}
	if vulns[0].MoreInfoURL != "https://example.com/advisory" {
		t.Errorf("URL = %q", vulns[0].MoreInfoURL)
	}
}

func TestAffectsModuleRequiresEcosystem(t *testing.T) {
	v := osvVuln{Affected: []osvAffected{{
		Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "PyPI"},
	}}}
	if affectsModule(v, "github.com/foo/bar") {
		t.Error("other ecosystem must not match Go module")
	}
}

func TestFixedVersionEdgeCases(t *testing.T) {
	// GIT ranges are ignored.
	v := osvVuln{Affected: []osvAffected{{
		Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
		Ranges:  []osvRange{{Type: "GIT", Events: []osvEvent{{Introduced: "0"}, {Fixed: "abc"}}}},
	}}}
	if got := fixedVersion(v, "github.com/foo/bar", "v1.0.0"); got != "" {
		t.Errorf("GIT range fixed = %q, want empty", got)
	}

	// Range with fixed but no introduced event affects from the start.
	events := []osvEvent{{Fixed: "1.5.0"}}
	if got, applies := fixForVersion(events, "v1.0.0"); !applies || got != "v1.5.0" {
		t.Errorf("implicit introduced: got (%q,%v)", got, applies)
	}
	if _, applies := fixForVersion(events, "v1.5.0"); applies {
		t.Error("version equal to fix must not be affected")
	}

	// Introduced after the queried version is not applicable.
	events = []osvEvent{{Introduced: "2.0.0"}, {Fixed: "2.1.0"}}
	if _, applies := fixForVersion(events, "v1.0.0"); applies {
		t.Error("interval starting after current version must not apply")
	}

	// Amounts without fixed event in the active interval.
	events = []osvEvent{{Introduced: "1.0.0"}, {Fixed: "1.2.0"}, {Introduced: "1.3.0"}}
	if got, applies := fixForVersion(events, "v1.5.0"); !applies || got != "" {
		t.Errorf("open interval got (%q,%v), want (\"\", true)", got, applies)
	}

	// Multiple affected entries: picks the one for the queried module.
	v = osvVuln{Affected: []osvAffected{
		{
			Package: osvPackage{Name: "github.com/other/mod", Ecosystem: "Go"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "9.0.0"}}}},
		},
		{
			Package: osvPackage{Name: "github.com/foo/bar", Ecosystem: "Go"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.2.0"}}}},
		},
	}}
	if got := fixedVersion(v, "github.com/foo/bar", "v1.0.0"); got != "v1.2.0" {
		t.Errorf("fixedVersion = %q, want v1.2.0", got)
	}
}

// --- Enrichment ---

func TestEnrichWithExtraAndShortStatuses(t *testing.T) {
	deps := []module.Dependency{
		{Path: "github.com/foo/a", CurrentVersion: "v1.4.2", LatestVersion: "v1.4.5"},
		{Path: "github.com/foo/b", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	extra := []Status{
		newCheckedStatus([]Vulnerability{vulnHigh}),
		newCheckedStatus(nil),
		newCheckedStatus(nil),
	}
	items := EnrichWithStatuses(deps, extra)
	if len(items) != 2 {
		t.Fatalf("items = %d, want deps length", len(items))
	}
	if items[0].Fix != FixResolved || items[1].Fix != FixUnknown {
		t.Errorf("fixes = %v, %v", items[0].Fix, items[1].Fix)
	}

	short := EnrichWithStatuses(deps, []Status{newCheckedStatus([]Vulnerability{vulnHigh})})
	if len(short) != 2 {
		t.Fatalf("short items = %d", len(short))
	}
	if short[1].Status.CheckedOK() {
		t.Error("missing status must not be CheckedOK")
	}
	if !errors.Is(short[1].Status.Err, ErrUnavailable) {
		t.Errorf("missing status err = %v", short[1].Status.Err)
	}
}

func TestCheckerSendsOneProgressPerModuleWithNilProgressSafe(t *testing.T) {
	fp := newFakeProvider()
	fp.add("github.com/foo/a", vulnHigh)
	c := NewChecker(fp, nil)
	reqs := []Request{
		{Module: "github.com/foo/a", Version: "v1.0.0"},
		{Module: "github.com/foo/b", Version: "v1.0.0"},
	}
	// nil progress callback must be safe.
	if got := c.CheckAllWithProgress(context.Background(), reqs, nil); len(got) != 2 {
		t.Fatalf("statuses = %d", len(got))
	}

	done := make(chan int, 4)
	c.CheckAllWithProgress(context.Background(), reqs, func(d, total int, _ string) {
		if total != 2 {
			t.Errorf("total = %d, want 2", total)
		}
		done <- d
	})
	close(done)
	var seen []int
	for d := range done {
		seen = append(seen, d)
	}
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Errorf("progress sequence = %v, want [1 2]", seen)
	}
}

func TestCheckerUsesCustomBaseAndHeadersWithHttptest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	t.Cleanup(srv.Close)
	p := NewOSVProviderWithClient(srv.Client(), srv.URL)
	c := NewChecker(p, NewDiskCache(t.TempDir()))
	reqs := []Request{{Module: "github.com/foo/a", Version: "v1.0.0"}}
	c.CheckAll(context.Background(), reqs)
	c.CheckAll(context.Background(), reqs) // cache hit
	if hits.Load() != 1 {
		t.Errorf("http hits = %d, want 1 (second must be cached)", hits.Load())
	}
}
