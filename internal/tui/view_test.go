package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/pipeline"
	"github.com/kianooshaz/goup/internal/security"
	"github.com/kianooshaz/goup/internal/updater"
)

func TestLoadingViewContent(t *testing.T) {
	m := NewModel(nil, SecurityOn)
	m.loadingStage = pipeline.StageReading
	m.loadingMod = "github.com/gin-gonic/gin"
	m.loadingDone = 8
	m.loadingTotal = 24

	view := m.loadingView()
	for _, want := range []string{
		"goup — Go dependency updater",
		"Discovering dependencies...",
		"Checking github.com/gin-gonic/gin",
		"8 of 24",
		"q Cancel",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("loading view missing %q: %q", want, view)
		}
	}
}

func TestSkippedViewEmptyAndPopulated(t *testing.T) {
	m := newKeysModel("github.com/a")
	view := m.skippedView()
	if !strings.Contains(view, "Nothing was skipped") {
		t.Errorf("empty skipped view = %q", view)
	}

	m.skipped = []module.SkippedDependency{
		{Path: "github.com/broken", Reason: errors.New("network timeout")},
		{Path: "github.com/no-reason", Reason: nil},
	}
	view = m.skippedView()
	for _, want := range []string{
		"Skipped dependencies",
		"github.com/broken", "network timeout",
		"github.com/no-reason", "unknown reason",
		"Esc/s", "Back",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("skipped view missing %q: %q", want, view)
		}
	}
}

func TestErrorViewContent(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	view := m.errorView()
	if !strings.Contains(view, "✗ Error") || !strings.Contains(view, "q/Esc") {
		t.Errorf("error view = %q", view)
	}
	m.loadingErr = errors.New("explanation")
	if !strings.Contains(m.errorView(), "explanation") {
		t.Errorf("error view missing message: %q", m.errorView())
	}
}

func TestConfirmViewContent(t *testing.T) {
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", UpdateType: module.UpdateMajor},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0", UpdateType: module.UpdateMinor},
	}
	m := NewModel(nil, SecurityOff)
	m.items = itemsFromDeps(deps)
	m.confirmDeps = []int{0, 1, 99}
	view := m.confirmView()
	for _, want := range []string{
		"Upgrade dependencies",
		"3 dependencies selected",
		"github.com/foo/bar", "v1.0.0", "v2.0.0", "(major)",
		"github.com/foo/baz", "(minor)",
		"Enter", "Upgrade", "Esc", "Cancel",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("confirm view missing %q: %q", want, view)
		}
	}
}

func TestUpgradingViewContent(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	m.upgradeTotal = 12
	m.upgradeResults = []updater.Result{
		{Path: "github.com/foo/ok", Success: true},
		{Path: "github.com/foo/bad", Success: false, Error: "not found"},
	}
	view := m.upgradingView()
	for _, want := range []string{
		"Upgrading dependencies...",
		"github.com/foo/ok",
		"github.com/foo/bad",
		"not found",
		"pending...",
		"... and 5 more",
		"2 / 12 completed",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("upgrading view missing %q: %q", want, view)
		}
	}

	// Tidy line appears only once all results are in and at least one
	// dependency was processed.
	m.upgradeTotal = 2
	view = m.upgradingView()
	if !strings.Contains(view, "Running go mod tidy") {
		t.Errorf("upgrading view should mention tidy: %q", view)
	}
	if strings.Contains(view, "pending...") {
		t.Errorf("no pending rows expected: %q", view)
	}

	m.upgradeTotal = 0
	if strings.Contains(m.upgradingView(), "Running go mod tidy") {
		t.Error("tidy must not be shown when there are no dependencies")
	}
}

func TestDoneViewSuccessFailureAndSkipped(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	m.upgradeTotal = 3
	m.upgradeResults = []updater.Result{
		{Path: "github.com/foo/ok", OldVersion: "v1.0.0", NewVersion: "v1.1.0", Success: true},
		{Path: "github.com/foo/bad", Success: false, Error: "boom"},
	}
	view := m.doneView()
	for _, want := range []string{
		"Upgrade completed",
		"github.com/foo/ok", "v1.0.0", "v1.1.0",
		"github.com/foo/bad", "boom",
		"1 additional skipped",
		"1 succeeded", "1 failed", "1 skipped",
		"q/Esc/Enter", "Quit",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("done view missing %q: %q", want, view)
		}
	}

	m.upgradeErr = errors.New("tidy exploded")
	view = m.doneView()
	if !strings.Contains(view, "Upgrade finished with errors") {
		t.Errorf("error header missing: %q", view)
	}
	if !strings.Contains(view, "tidy exploded") {
		t.Errorf("error text missing: %q", view)
	}
}

func TestDetailViewAllStates(t *testing.T) {
	dep := module.Dependency{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", Indirect: true}

	// No security data guard.
	m := NewModel(nil, SecurityOff)
	m.items = itemsFromDeps([]module.Dependency{dep})
	m.detailIndex = 0
	if got := m.detailView(); !strings.Contains(got, "No security information available") {
		t.Errorf("guard message missing: %q", got)
	}

	// Unavailable with error.
	items := []security.DependencyStatus{ds(dep, security.Status{Checked: false, Err: errors.New("offline")}, security.FixUnknown)}
	m = newDetailModel(items)
	m.detailIndex = 0
	view := m.detailView()
	for _, want := range []string{"Security details", "indirect dependency", "Security information unavailable", "offline"} {
		if !strings.Contains(view, want) {
			t.Errorf("unavailable detail missing %q: %q", want, view)
		}
	}

	// Unavailable with nil error uses fallback reason.
	items = []security.DependencyStatus{ds(dep, security.Status{Checked: false}, security.FixUnknown)}
	m = newDetailModel(items)
	m.detailIndex = 0
	if !strings.Contains(m.detailView(), "The vulnerability database could not be reached.") {
		t.Errorf("fallback reason missing: %q", m.detailView())
	}

	// Clean.
	items = []security.DependencyStatus{ds(dep, cleanStatus(), security.FixUnknown)}
	m = newDetailModel(items)
	m.detailIndex = 0
	if !strings.Contains(m.detailView(), "No known vulnerabilities") {
		t.Errorf("clean detail missing all-clear: %q", m.detailView())
	}

	// Vulnerable with multiple vulnerabilities and all fix assessments.
	vulns := []security.Vulnerability{
		{ID: "GO-1", Summary: "a long summary for wrapping", Severity: security.SeverityHigh, FixedIn: "v1.5.0", MoreInfoURL: "https://example.com/go1"},
		{ID: "GO-2", Summary: "second", Severity: security.SeverityMedium, FixedIn: "", MoreInfoURL: ""},
	}
	for _, fix := range []struct {
		assessment security.FixAssessment
		want       string
	}{
		{security.FixResolved, "resolves the known vulnerabilities"},
		{security.FixPartial, "fixes some, but not all"},
		{security.FixUnresolved, "does not fix the known vulnerabilities"},
		{security.FixNoneAvailable, "No fixed version is known yet"},
		{security.FixUnknown, "Unable to determine"},
	} {
		items = []security.DependencyStatus{ds(dep, vulnStatus(vulns...), fix.assessment)}
		m = newDetailModel(items)
		m.detailIndex = 0
		view = m.detailView()
		for _, want := range []string{
			"GO-1", "GO-2", "Fixed in:", "v1.5.0", "no fixed version known",
			"More info:", "https://example.com/go1", "Available upgrade:", "v2.0.0", fix.want,
		} {
			if !strings.Contains(view, want) {
				t.Errorf("detail view (fix=%v) missing %q: %q", fix.assessment, want, view)
			}
		}
	}
}

func TestWrapTextAdditionalCases(t *testing.T) {
	if got := wrapText("", 60, 4); got != "" {
		t.Errorf("wrapText empty = %q", got)
	}
	if got := wrapText("hello world", 8, 4); got != "hello world" {
		t.Errorf("narrow width should return unchanged, got %q", got)
	}
	got := wrapText("one   two\tthree", 20, 2)
	if got != "one two three" {
		t.Errorf("whitespace normalization = %q", got)
	}
	// Long unbreakable word is kept intact.
	got = wrapText("supercalifragilisticexpialidocious", 10, 2)
	if got != "supercalifragilisticexpialidocious" {
		t.Errorf("long word = %q", got)
	}
}

func TestSeverityBadgesAndCompact(t *testing.T) {
	if got := severityBadge(security.SeverityNone, 0); !strings.Contains(got, "✓") {
		t.Errorf("None badge = %q", got)
	}
	if got := severityBadge(security.SeverityUnknown, 0); !strings.Contains(got, "UNKNOWN") {
		t.Errorf("Unknown badge = %q", got)
	}
	if got := severityBadge(security.SeverityLow, 1); !strings.Contains(got, "LOW") {
		t.Errorf("Low badge = %q", got)
	}
	if got := severityBadge(security.SeverityCritical, 3); !strings.Contains(got, "CRITICAL (3)") {
		t.Errorf("Critical count badge = %q", got)
	}
	if got := severityBadge(security.Severity(42), 0); !strings.Contains(got, "UNKNOWN") {
		t.Errorf("unknown severity value = %q", got)
	}
	if got := severityBadgeCompact(security.SeverityHigh, 2); !strings.Contains(got, "2") || !strings.Contains(got, "🟠") {
		t.Errorf("compact badge = %q", got)
	}
	if got := severityBadgeCompact(security.Severity(42), 4); !strings.Contains(got, "4") || !strings.Contains(got, "⚪") {
		t.Errorf("compact unknown badge = %q", got)
	}
}

func TestSecurityColumnStatesExtra(t *testing.T) {
	dep := module.Dependency{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}

	private := ds(dep, security.Status{Checked: false, Err: fmt.Errorf("wrap: %w", security.ErrPrivateModule)}, security.FixUnknown)
	if got := securityColumn(private); !strings.Contains(got, "private module: not checked") {
		t.Errorf("private status = %q", got)
	}

	failed := ds(dep, security.Status{Checked: false, Err: errors.New("network")}, security.FixUnknown)
	if got := securityColumn(failed); !strings.Contains(got, "security check failed") {
		t.Errorf("failed status = %q", got)
	}

	reachable := ds(dep, security.Status{
		Checked:         true,
		Severity:        security.SeverityHigh,
		Reachability:    security.ReachabilityReachable,
		Vulnerabilities: []security.Vulnerability{{ID: "X", Severity: security.SeverityHigh}},
	}, security.FixResolved)
	if got := securityColumn(reachable); !strings.Contains(got, "HIGH") || !strings.Contains(got, "reachable") {
		t.Errorf("reachable status = %q", got)
	}

	depOnly := ds(dep, security.Status{
		Checked:         true,
		Severity:        security.SeverityMedium,
		Reachability:    security.ReachabilityDependencyOnly,
		Vulnerabilities: []security.Vulnerability{{ID: "X", Severity: security.SeverityMedium}},
	}, security.FixResolved)
	if got := securityColumn(depOnly); !strings.Contains(got, "dependency-only") {
		t.Errorf("dependency-only status = %q", got)
	}

	multi := ds(dep, vulnStatus(testVulnHigh, testVulnMedium), security.FixResolved)
	if got := securityColumn(multi); !strings.Contains(got, "HIGH (2)") {
		t.Errorf("multi-vuln status = %q", got)
	}
}

func TestSummarizeRenderPluralization(t *testing.T) {
	items := []security.DependencyStatus{
		ds(module.Dependency{Path: "github.com/a"}, cleanStatus(), security.FixUnknown),
	}
	if s := Summarize(items); s.HasIssues() || s.Render() != "" {
		t.Errorf("clean summary should be empty: %+v -> %q", s, s.Render())
	}

	failedOne := []security.DependencyStatus{
		ds(module.Dependency{Path: "github.com/a"}, security.Status{Checked: false, Err: errors.New("x")}, security.FixUnknown),
	}
	rendered := Summarize(failedOne).Render()
	if !strings.Contains(rendered, "1 dependency could not be checked") {
		t.Errorf("singular failed = %q", rendered)
	}

	both := append(failedOne,
		ds(module.Dependency{Path: "github.com/b"}, vulnStatus(testVulnHigh), security.FixResolved),
		ds(module.Dependency{Path: "github.com/c"}, security.Status{Checked: false, Err: errors.New("y")}, security.FixUnknown),
	)
	s := Summarize(both)
	if s.TotalVulnerable != 1 || s.FailedChecks != 2 {
		t.Errorf("summary = %+v", s)
	}
	rendered = s.Render()
	for _, want := range []string{"1 vulnerable dependency", "2 dependencies could not be checked", "🟠 1"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered summary missing %q: %q", want, rendered)
		}
	}
}

func TestListViewStatesAndContent(t *testing.T) {
	deps := []module.Dependency{
		{Path: "github.com/clean", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: "github.com/vuln", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0", Indirect: true},
	}

	// Security off: no security column, disabled notice, help omits details.
	m := newModelWithSecurity(deps, nil, SecurityOff)
	view := m.listView()
	if !strings.Contains(view, "security check disabled") {
		t.Errorf("disabled notice missing: %q", view)
	}
	if strings.Contains(view, "  Security") {
		t.Errorf("security column must not render with security off: %q", view)
	}
	if strings.Contains(view, "Security details") {
		t.Errorf("security details help must be hidden: %q", view)
	}
	if !strings.Contains(view, "2 updates available") {
		t.Errorf("updates subtitle missing: %q", view)
	}

	// Security on with a vulnerable row.
	items := securityItemsFor(deps, "github.com/vuln")
	m = newModelWithSecurity(deps, items, SecurityOn)
	view = m.listView()
	for _, want := range []string{
		"Dependency", "Current", "Latest", "Type", "Security",
		"github.com/vuln", "indirect", "HIGH", "fixed by upgrade",
		"1 vulnerable dependency", "Security details",
		"no dependencies selected",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("security list missing %q: %q", want, view)
		}
	}

	// Selected row uses the selected checkbox marker.
	m.selected["github.com/vuln"] = true
	if !strings.Contains(m.listView(), "◉") {
		t.Errorf("selected marker missing: %q", m.listView())
	}

	// Filter header singular and plural match counts.
	m.setQuery("vuln")
	if view = m.listView(); !strings.Contains(view, "Filter: vuln") || !strings.Contains(view, "(1 match)") {
		t.Errorf("filter singular header = %q", view)
	}
	m.setQuery("github.com")
	if view = m.listView(); !strings.Contains(view, "(2 matches)") {
		t.Errorf("filter plural header = %q", view)
	}

	// Empty search result.
	m.setQuery("nothing-matches")
	view = m.listView()
	if !strings.Contains(view, "No dependencies found.") || !strings.Contains(view, "Clear search") {
		t.Errorf("empty search state = %q", view)
	}
}

func TestListViewEmptyStates(t *testing.T) {
	// No result yet.
	m := NewModel(nil, SecurityOff)
	if !strings.Contains(m.listView(), "No dependencies found.") {
		t.Errorf("pre-result empty state = %q", m.listView())
	}

	// Up to date.
	m.haveResult = true
	if !strings.Contains(m.listView(), "All dependencies are up to date.") {
		t.Errorf("up-to-date state = %q", m.listView())
	}
	m.skipped = []module.SkippedDependency{{Path: "github.com/x", Reason: errors.New("bad")}}
	if !strings.Contains(m.listView(), "1 dependencies skipped") {
		t.Errorf("empty state should surface skipped count: %q", m.listView())
	}

	// Security only, all clean.
	cleanItems := []security.DependencyStatus{ds(module.Dependency{Path: "github.com/a"}, cleanStatus(), security.FixUnknown)}
	m = newModelWithSecurity([]module.Dependency{{Path: "github.com/a"}}, cleanItems, SecurityOnly)
	m.haveResult = true
	if !strings.Contains(m.listView(), "No vulnerable dependencies among the available updates.") {
		t.Errorf("security-only clean state = %q", m.listView())
	}

	// Security only, check failed.
	failedItems := []security.DependencyStatus{ds(module.Dependency{Path: "github.com/a"}, security.Status{Checked: false, Err: errors.New("offline")}, security.FixUnknown)}
	m = newModelWithSecurity([]module.Dependency{{Path: "github.com/a"}}, failedItems, SecurityOnly)
	m.haveResult = true
	view := m.listView()
	if !strings.Contains(view, "No confirmed vulnerabilities") || !strings.Contains(view, "could not be checked") || !strings.Contains(view, "Run without --security") {
		t.Errorf("security-only failed state = %q", view)
	}
}

func TestListViewSecurityOnlySubtitlesAndSelection(t *testing.T) {
	deps := []module.Dependency{
		{Path: "github.com/v1", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: "github.com/v2", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	items := []security.DependencyStatus{
		ds(deps[0], vulnStatus(testVulnHigh), security.FixResolved),
		ds(deps[1], vulnStatus(testVulnMedium), security.FixResolved),
	}
	m := newModelWithSecurity(deps, items, SecurityOnly)
	if view := m.listView(); !strings.Contains(view, "2 vulnerable dependencies") {
		t.Errorf("plural subtitle missing: %q", view)
	}
	m.selected["github.com/v1"] = true
	if view := m.listView(); !strings.Contains(view, "1 selected") || !strings.Contains(view, "vulnerable dependencies") {
		t.Errorf("security-only selection count = %q", view)
	}

	m2 := newModelWithSecurity(deps[:1], items[:1], SecurityOnly)
	if view := m2.listView(); !strings.Contains(view, "1 vulnerable dependency") {
		t.Errorf("singular subtitle missing: %q", view)
	}
}

func TestListViewScrollingFooter(t *testing.T) {
	paths := make([]string, 5)
	for i := range paths {
		paths[i] = fmt.Sprintf("github.com/org/mod-%d", i)
	}
	m := newKeysModel(paths...)
	m.height = 12 // listHeight = 2
	m.Update(keyMsgDown())
	m.Update(keyMsgDown())
	view := m.listView()
	if !strings.Contains(view, "Showing 2-3 of 5") {
		t.Errorf("scroll footer missing: %q", view)
	}

	m.height = 100 // everything fits, no scroll footer
	m.topIndex = 0
	m.cursor = 0
	if strings.Contains(m.listView(), "Showing") {
		t.Errorf("scroll footer should be hidden when everything fits: %q", m.listView())
	}
}

func TestRenderHelpModesAndSearchHelp(t *testing.T) {
	m := newModelWithSecurity(
		[]module.Dependency{{Path: "github.com/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}},
		[]security.DependencyStatus{ds(module.Dependency{Path: "github.com/a"}, cleanStatus(), security.FixUnknown)},
		SecurityOn,
	)
	help := m.renderHelp()
	for _, want := range []string{"Navigate", "Select", "Search", "Security details", "Skipped", "Upgrade", "Quit"} {
		if !strings.Contains(help, want) {
			t.Errorf("help missing %q: %q", want, help)
		}
	}

	m.secMode = SecurityOff
	help = m.renderHelp()
	if strings.Contains(help, "Security details") {
		t.Errorf("help should hide details without security: %q", help)
	}

	m.searching = true
	help = m.renderHelp()
	for _, want := range []string{"Type", "Search", "Navigate", "Select", "Enter", "Apply", "Esc", "Clear"} {
		if !strings.Contains(help, want) {
			t.Errorf("search help missing %q: %q", want, help)
		}
	}
}

func TestPadRightAndPluralHelpers(t *testing.T) {
	if got := padRight("ab", 5); got != "ab   " {
		t.Errorf("padRight = %q", got)
	}
	if got := padRight("abcdef", 3); got != "abcdef " {
		t.Errorf("overflow padRight = %q", got)
	}
	wide := "日本"
	if got := padRight(wide, 6); lipgloss.Width(got) != 6 {
		t.Errorf("wide padRight = %q width=%d, want 6", got, lipgloss.Width(got))
	}
	if plural(1) != "" || plural(0) != "es" || plural(2) != "es" {
		t.Error("plural suffixes wrong")
	}
	if pluralWord(1, "x", "xs") != "x" || pluralWord(2, "x", "xs") != "xs" || pluralWord(0, "x", "xs") != "xs" {
		t.Error("pluralWord wrong")
	}
}

func TestListHeightAndEnsureCursorVisibleEdgeCases(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	m.height = 5 // below minimum chrome -> minListHeight
	if got := m.listHeight(); got != minListHeight {
		t.Errorf("listHeight small = %d, want %d", got, minListHeight)
	}
	m.height = 30
	if got := m.listHeight(); got != 20 {
		t.Errorf("listHeight = %d, want 20", got)
	}

	// Cursor below current window scrolls down; cursor above scrolls up.
	m.cursor = 25
	m.topIndex = 0
	m.ensureCursorVisible()
	if m.topIndex != 25-20+1 {
		t.Errorf("topIndex = %d, want 6", m.topIndex)
	}
	m.cursor = 2
	m.ensureCursorVisible()
	if m.topIndex != 2 {
		t.Errorf("topIndex = %d, want 2", m.topIndex)
	}
}

func keyMsgDown() tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyDown}
}

// Keep time imported only when needed by other tests? this pin guards
// the upgrade deadline value.
func TestUpgradeDeadlineConstant(t *testing.T) {
	if upgradeDeadline != 10*time.Minute {
		t.Errorf("upgradeDeadline = %v, want 10m", upgradeDeadline)
	}
}

func TestUnknownScreenRendersEmpty(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	m.screen = screen(99)
	if got := m.View(); got != "" {
		t.Errorf("unknown screen view = %q, want empty", got)
	}
}
