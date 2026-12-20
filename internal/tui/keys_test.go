package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/pipeline"
	"github.com/kianooshaz/goup/internal/security"
)

func newKeysModel(paths ...string) *Model {
	deps := make([]module.Dependency, len(paths))
	for i, p := range paths {
		deps[i] = module.Dependency{Path: p, CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}
	}
	m := NewModel(nil, SecurityOff)
	m.items = itemsFromDeps(deps)
	m.screen = screenList
	m.rebuildVisible()
	return m
}

func TestLoadingKeysCancelAndQuit(t *testing.T) {
	for _, typ := range []tea.KeyType{tea.KeyRunes, tea.KeyEscape, tea.KeyCtrlC} {
		m := NewModel(nil, SecurityOn)
		cancelled := false
		m.cancel = func() { cancelled = true }

		var msg tea.KeyMsg
		if typ == tea.KeyRunes {
			msg = tea.KeyMsg{Type: typ, Runes: []rune("q")}
		} else {
			msg = tea.KeyMsg{Type: typ}
		}
		_, cmd := m.Update(msg)
		if cmd == nil {
			t.Errorf("key %v should quit during loading", typ)
		}
		if !cancelled {
			t.Errorf("key %v should cancel loading", typ)
		}
	}
}

func TestLoadingOtherKeysIgnored(t *testing.T) {
	m := NewModel(nil, SecurityOn)
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	if cmd != nil {
		t.Error("unrelated key during loading should not return a command")
	}
	if m.screen != screenLoading {
		t.Errorf("screen = %v", m.screen)
	}
}

func TestListNavigationJKMovesCursor(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b", "github.com/c")

	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("j")})
	if m.cursor != 1 {
		t.Errorf("j cursor = %d, want 1", m.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("k")})
	if m.cursor != 0 {
		t.Errorf("k cursor = %d, want 0", m.cursor)
	}
	// Up at the top stays put.
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.cursor != 0 {
		t.Errorf("up at top cursor = %d, want 0", m.cursor)
	}
	// Down past the end stays at the last row.
	for i := 0; i < 10; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	if m.cursor != 2 {
		t.Errorf("down past end cursor = %d, want 2", m.cursor)
	}
}

func TestListNavigationKeepsCursorVisible(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b", "github.com/c", "github.com/d", "github.com/e")
	m.height = 12 // listHeight = 2
	if m.listHeight() != 2 {
		t.Fatalf("listHeight = %d, want 2", m.listHeight())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.topIndex != 1 {
		t.Errorf("topIndex = %d, want 1 after moving past viewport", m.topIndex)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.topIndex != 0 {
		t.Errorf("topIndex = %d, want 0 after moving up", m.topIndex)
	}
}

func TestListSelectionKeysAndBounds(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b", "github.com/c")

	// Space toggles current row off and on.
	m.Update(tea.KeyMsg{Type: tea.KeySpace})
	if !m.isSelected(0) {
		t.Error("space should select row 0")
	}
	m.Update(tea.KeyMsg{Type: tea.KeySpace})
	if m.isSelected(0) {
		t.Error("space should deselect row 0")
	}

	// "a" selects all visible items, "n" clears.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	if len(m.selectedIndices()) != 3 {
		t.Errorf("selected = %v, want 3", m.selectedIndices())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")})
	if len(m.selectedIndices()) != 0 {
		t.Errorf("selected after n = %v, want none", m.selectedIndices())
	}

	// Selection helpers tolerate out-of-range indices.
	m.toggleSelection(-1)
	m.toggleSelection(100)
	if m.isSelected(-1) || m.isSelected(100) {
		t.Error("out-of-range selection must be false")
	}
}

func TestSelectAllOnlySelectsFilteredRows(t *testing.T) {
	m := newKeysModel("github.com/alpha", "github.com/beta")
	m.handleListKey(key("/"))
	m.handleSearchKey(key("beta"))
	m.handleSearchKey(key("enter"))
	if len(m.visible) != 1 || m.visible[0] != 1 {
		t.Fatalf("visible = %v, want [1]", m.visible)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	if !m.isSelected(1) {
		t.Error("filtered item should be selected")
	}
	if m.isSelected(0) {
		t.Error("hidden item must not be selected by 'a' while filtered")
	}
}

func TestEnterWithoutSelectionIsNoop(t *testing.T) {
	m := newKeysModel("github.com/a")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.screen != screenList {
		t.Errorf("screen = %v, want list", m.screen)
	}
}

func TestListDetailsAndSkippedKeys(t *testing.T) {
	deps := []module.Dependency{{Path: "github.com/vuln", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}}
	items := securityItemsFor(deps, "github.com/vuln")
	m := newModelWithSecurity(deps, items, SecurityOn)
	m.Update(tea.KeyMsg{Type: tea.KeyDown}) // no-op on single row
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if m.screen != screenDetail {
		t.Fatalf("d screen = %v, want detail", m.screen)
	}
	if m.detailIndex != m.visible[m.cursor] {
		t.Errorf("detailIndex = %d", m.detailIndex)
	}
	// Esc, q, d, enter all return to list; ctrl+c quits.
	for _, msg := range []tea.KeyMsg{
		{Type: tea.KeyEscape},
		{Type: tea.KeyRunes, Runes: []rune("q")},
		{Type: tea.KeyRunes, Runes: []rune("d")},
		{Type: tea.KeyEnter},
	} {
		m.screen = screenDetail
		_, cmd := m.Update(msg)
		if cmd != nil {
			t.Errorf("key %v should not quit from detail", msg.String())
		}
		if m.screen != screenList {
			t.Errorf("key %v screen = %v, want list", msg.String(), m.screen)
		}
	}
	m.screen = screenDetail
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC}); cmd == nil {
		t.Error("ctrl+c from detail must quit")
	}

	// "s" only opens skipped when something was skipped.
	m.screen = screenList
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	if m.screen != screenList {
		t.Error("s must be inert without skipped modules")
	}
	m.skipped = []module.SkippedDependency{{Path: "github.com/x", Reason: nil}}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	if m.screen != screenSkipped {
		t.Fatalf("s screen = %v, want skipped", m.screen)
	}
	for _, msg := range []tea.KeyMsg{
		{Type: tea.KeyEscape},
		{Type: tea.KeyRunes, Runes: []rune("q")},
		{Type: tea.KeyRunes, Runes: []rune("s")},
		{Type: tea.KeyEnter},
	} {
		m.screen = screenSkipped
		if _, cmd := m.Update(msg); cmd != nil {
			t.Errorf("key %v should not quit from skipped", msg.String())
		}
		if m.screen != screenList {
			t.Errorf("key %v screen = %v, want list", msg.String(), m.screen)
		}
	}
	m.screen = screenSkipped
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC}); cmd == nil {
		t.Error("ctrl+c from skipped must quit")
	}
}

func TestListQuitAndEscClearFilter(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b")

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Error("q should quit list")
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Error("ctrl+c should quit list")
	}

	// Esc with active kept filter clears it instead of quitting.
	m.setQuery("a")
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEscape})
	if cmd != nil {
		t.Error("esc with active filter should not quit")
	}
	if m.query != "" {
		t.Errorf("query = %q, want empty", m.query)
	}

	// Esc with no filter quits.
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEscape})
	if cmd == nil {
		t.Error("esc with no filter should quit")
	}
}

func TestDoneAndErrorScreensQuitOnAllKeys(t *testing.T) {
	for _, scr := range []screen{screenDone, screenError} {
		for _, msg := range []tea.KeyMsg{
			{Type: tea.KeyRunes, Runes: []rune("q")},
			{Type: tea.KeyEscape},
			{Type: tea.KeyEnter},
			{Type: tea.KeyCtrlC},
		} {
			m := newKeysModel("github.com/a")
			m.screen = scr
			if _, cmd := m.Update(msg); cmd == nil {
				t.Errorf("screen %v key %v should quit", scr, msg.String())
			}
		}
	}
}

func TestSearchAdditionalKeys(t *testing.T) {
	m := newKeysModel("github.com/alpha", "github.com/beta")
	m.handleListKey(key("/"))

	// ctrl+c quits from search mode.
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Error("ctrl+c in search should quit")
	}

	// ctrl+h removes a character.
	m.handleSearchKey(key("a"))
	m.handleSearchKey(key("b"))
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlH})
	if m.query != "a" {
		t.Errorf("ctrl+h query = %q, want a", m.query)
	}

	// Backspace on empty query is a no-op and must not panic.
	m.handleSearchKey(key("esc"))
	m.handleListKey(key("/"))
	m.handleSearchKey(key("backspace"))
	if m.query != "" {
		t.Errorf("query after empty backspace = %q", m.query)
	}

	// Unicode input is inserted as a whole rune.
	m.handleSearchKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("م")})
	if m.query != "م" {
		t.Errorf("unicode query = %q, want م", m.query)
	}
	if !strings.Contains(m.listView(), "Search:") {
		t.Error("search view should render input line")
	}
}

func TestSearchUpDownBoundaries(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b")
	m.handleListKey(key("/"))
	m.handleSearchKey(key("up"))
	if m.cursor != 0 {
		t.Errorf("up at top cursor = %d, want 0", m.cursor)
	}
	m.handleSearchKey(key("down"))
	m.handleSearchKey(key("down"))
	m.handleSearchKey(key("down"))
	if m.cursor != 1 {
		t.Errorf("down past end cursor = %d, want 1", m.cursor)
	}
	m.handleSearchKey(key("up"))
	if m.cursor != 0 {
		t.Errorf("up cursor = %d, want 0", m.cursor)
	}
}

func TestApplyResultPrunesStaleSelectionsAndResetsScreen(t *testing.T) {
	m := newKeysModel("github.com/a", "github.com/b")
	m.selected["github.com/a"] = true
	m.selected["github.com/gone"] = true
	m.screen = screenLoading

	deps := []module.Dependency{{Path: "github.com/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}}
	m.Update(pipelineResultMsg{result: pipeline.Result{Items: itemsFromDeps(deps)}})

	if m.screen != screenList {
		t.Errorf("screen = %v, want list", m.screen)
	}
	if !m.isSelected(0) {
		t.Error("selection for existing module should survive ApplyResult")
	}
	if _, ok := m.selected["github.com/gone"]; ok {
		t.Error("stale selection should be pruned")
	}
	if len(m.skipped) != 0 || !m.haveResult {
		t.Errorf("result state not applied: skipped=%v haveResult=%v", m.skipped, m.haveResult)
	}
}

func TestApplyResultSecurityDisabledTurnsSecurityOff(t *testing.T) {
	m := NewModel(nil, SecurityOn)
	deps := []module.Dependency{{Path: "github.com/a", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"}}
	m.Update(pipelineResultMsg{result: pipeline.Result{
		Items:            itemsFromDeps(deps),
		SecurityDisabled: true,
	}})
	if m.secMode != SecurityOff {
		t.Errorf("secMode = %v, want SecurityOff", m.secMode)
	}
	if m.hasSecurityData() {
		t.Error("disabled security must have no security data")
	}
}

func TestSearchWithSecurityOnlyAndFilteredListDetailIndex(t *testing.T) {
	deps := []module.Dependency{
		{Path: "github.com/clean", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
		{Path: "github.com/vuln", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0"},
	}
	items := securityItemsFor(deps, "github.com/vuln")
	m := newModelWithSecurity(deps, items, SecurityOn)
	m.handleListKey(key("/"))
	for _, c := range "vuln" {
		m.handleSearchKey(key(string(c)))
	}
	if len(m.visible) != 1 || m.visible[0] != 1 {
		t.Fatalf("visible = %v, want [1]", m.visible)
	}
	m.handleSearchKey(key("d"))
	// d is printable in search mode, so it filters rather than opening detail.
	if m.screen != screenList || m.query != "vulnd" {
		t.Errorf("search mode should treat d as text: query=%q screen=%v", m.query, m.screen)
	}
	m.handleSearchKey(key("backspace"))
	m.handleSearchKey(key("enter"))
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if m.screen != screenDetail {
		t.Fatalf("detail screen = %v", m.screen)
	}
	if m.detailIndex != 1 {
		t.Errorf("detailIndex = %d, want 1 (vulnerable item)", m.detailIndex)
	}
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEscape}); cmd != nil {
		t.Error("esc from detail should return, not quit")
	}
	// Detail on non-vulnerable item still works when security is on.
	m.cursor = 0 // cursor is clamped; set query to clean item for deterministic selection
	m.setQuery("clean")
	if len(m.visible) != 1 {
		t.Fatalf("visible after clean filter = %v", m.visible)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if m.screen != screenDetail {
		t.Error("d should open detail for a clean item when security data exists")
	}
	if m.detailIndex != 0 {
		t.Errorf("detailIndex = %d, want 0", m.detailIndex)
	}
}

func TestInertKeysAndUnknownScreen(t *testing.T) {
	m := newKeysModel("github.com/a")
	// Unknown key on list is ignored.
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("z")}); cmd != nil {
		t.Error("unknown key on list should be inert")
	}
	// Random keys on detail/skipped/done/upgrading are inert.
	random := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("z")}
	for _, scr := range []screen{screenDetail, screenSkipped, screenDone, screenError, screenUpgrading} {
		m.screen = scr
		if _, cmd := m.Update(random); cmd != nil {
			t.Errorf("random key on screen %v should be inert", scr)
		}
	}
	// Unknown screen is inert and renders empty.
	m.screen = screen(123)
	if _, cmd := m.Update(random); cmd != nil {
		t.Error("unknown screen should be inert")
	}
	if got := m.View(); got != "" {
		t.Errorf("unknown screen view = %q", got)
	}
}

func TestWindowSizeAndUnknownMessages(t *testing.T) {
	m := newKeysModel("github.com/a")
	_, cmd := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	if cmd != nil {
		t.Error("WindowSizeMsg should not return a command")
	}
	if m.width != 120 || m.height != 40 {
		t.Errorf("size = %dx%d, want 120x40", m.width, m.height)
	}
	if got := m.listHeight(); got != 30 {
		t.Errorf("listHeight = %d, want 30", got)
	}
	// Unknown message type is ignored.
	if _, cmd := m.Update(struct{}{}); cmd != nil {
		t.Error("unknown message should not return a command")
	}
}

func TestInitAndWaitForPipelineEdgeCases(t *testing.T) {
	m := NewModel(nil, SecurityOff)
	m.screen = screenList
	if cmd := m.Init(); cmd != nil {
		t.Error("Init with no init cmd and not loading should return nil")
	}
	m.initCmd = func() tea.Msg { return nil }
	if cmd := m.Init(); cmd == nil {
		t.Error("Init should return the registered init command")
	}
	if m.initCmd != nil {
		t.Error("initCmd should fire only once")
	}
	if cmd := m.Init(); cmd != nil {
		t.Error("second Init should return nil")
	}

	if cmd := m.waitForPipeline(); cmd != nil {
		t.Error("waitForPipeline with nil channel should return nil")
	}
	ch := make(chan pipeline.Event)
	close(ch)
	m.pipelineEvents = ch
	cmd := m.waitForPipeline()
	if cmd == nil {
		t.Fatal("expected a read command for a non-nil channel")
	}
	if msg := cmd(); msg != nil {
		t.Errorf("closed channel should yield nil msg, got %T", msg)
	}
}

func TestSpinnerTickIgnoredOutsideLoading(t *testing.T) {
	m := newKeysModel("github.com/a")
	m.screen = screenList
	if _, cmd := m.Update(spinner.TickMsg{}); cmd != nil {
		t.Error("spinner tick outside loading should be ignored")
	}
}

func TestUnusedSecurityDetailKeyInertWithoutData(t *testing.T) {
	m := newKeysModel("github.com/a")
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if m.screen != screenList {
		t.Errorf("d without security data should be inert, screen = %v", m.screen)
	}
	// Detail guards also handle out-of-range indices.
	m.screen = screenDetail
	m.items = []security.DependencyStatus{{}}
	m.secMode = SecurityOn
	m.detailIndex = -1
	if got := m.detailView(); !strings.Contains(got, "No security information") {
		t.Errorf("detailView guard = %q", got)
	}
}
