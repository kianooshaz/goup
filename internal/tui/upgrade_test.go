package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/updater"
)

// fakeUpgrader emits scripted progress updates. It records the context and
// dependency slice it was invoked with.
type fakeUpgrader struct {
	mu      sync.Mutex
	ctx     context.Context
	deps    []module.Dependency
	updates []updater.ProgressUpdate
	started chan struct{}
}

func (f *fakeUpgrader) Upgrade(ctx context.Context, deps []module.Dependency, progress chan<- updater.ProgressUpdate) {
	f.mu.Lock()
	f.ctx = ctx
	f.deps = append([]module.Dependency(nil), deps...)
	f.mu.Unlock()
	if f.started != nil {
		close(f.started)
	}
	for _, u := range f.updates {
		progress <- u
	}
	close(progress)
}

func (f *fakeUpgrader) recorded() (context.Context, []module.Dependency) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ctx, append([]module.Dependency(nil), f.deps...)
}

// blockingUpgrader waits for context cancellation before reporting Done.
type blockingUpgrader struct {
	ctxCh chan context.Context
}

func (b *blockingUpgrader) Upgrade(ctx context.Context, deps []module.Dependency, progress chan<- updater.ProgressUpdate) {
	b.ctxCh <- ctx
	<-ctx.Done()
	progress <- updater.ProgressUpdate{Done: true, Err: ctx.Err()}
	close(progress)
}

func upgradeTestModel(u Upgrader) *Model {
	deps := []module.Dependency{
		{Path: "github.com/foo/bar", CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", UpdateType: module.UpdateMajor},
		{Path: "github.com/foo/baz", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0", UpdateType: module.UpdateMinor},
	}
	m := NewModel(u, SecurityOff)
	m.items = itemsFromDeps(deps)
	m.screen = screenList
	m.rebuildVisible()
	return m
}

// driveMsg executes a command and feeds its messages back until the
// returned command chain stops, mirroring Bubble Tea's runtime for a
// single-screen interaction.
func driveMsg(t *testing.T, m *Model, cmd tea.Cmd) {
	t.Helper()
	for cmd != nil {
		msg := cmd()
		if msg == nil {
			return
		}
		_, cmd = m.Update(msg)
	}
}

func TestFullUpgradeFlowSuccess(t *testing.T) {
	u := &fakeUpgrader{updates: []updater.ProgressUpdate{
		{Result: updater.Result{Path: "github.com/foo/bar", OldVersion: "v1.0.0", NewVersion: "v2.0.0", Success: true}, Completed: 1, Total: 2},
		{Result: updater.Result{Path: "github.com/foo/baz", OldVersion: "v1.0.0", NewVersion: "v1.1.0", Success: true}, Completed: 2, Total: 2},
		{Done: true, Completed: 2, Total: 2},
	}}
	m := upgradeTestModel(u)

	// Select all and move to confirmation.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	if len(m.selectedIndices()) != 2 {
		t.Fatalf("selected = %v, want all 2", m.selectedIndices())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.screen != screenConfirm {
		t.Fatalf("screen = %v, want confirm", m.screen)
	}
	if len(m.confirmDeps) != 2 {
		t.Fatalf("confirmDeps = %v", m.confirmDeps)
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.screen != screenUpgrading {
		t.Fatalf("screen = %v, want upgrading", m.screen)
	}
	if cmd == nil {
		t.Fatal("Enter on confirm must return the start-upgrade command")
	}
	driveMsg(t, m, cmd)

	if m.screen != screenDone {
		t.Fatalf("screen = %v, want done", m.screen)
	}
	if m.upgradeErr != nil {
		t.Errorf("upgradeErr = %v", m.upgradeErr)
	}
	if len(m.upgradeResults) != 2 {
		t.Fatalf("upgradeResults = %+v", m.upgradeResults)
	}
	ctx, deps := u.recorded()
	if ctx == nil {
		t.Error("upgrader context was not set")
	}
	if len(deps) != 2 || deps[0].Path != "github.com/foo/bar" || deps[1].Path != "github.com/foo/baz" {
		t.Errorf("upgrader deps = %+v", deps)
	}
	view := m.View()
	for _, want := range []string{"Upgrade completed", "github.com/foo/bar", "github.com/foo/baz", "2 succeeded"} {
		if !strings.Contains(view, want) {
			t.Errorf("done view missing %q: %q", want, view)
		}
	}
}

func TestUpgradeFlowReportsTidyError(t *testing.T) {
	tidyErr := errors.New("go mod tidy failed: network down")
	u := &fakeUpgrader{updates: []updater.ProgressUpdate{
		{Result: updater.Result{Path: "github.com/foo/bar", OldVersion: "v1.0.0", NewVersion: "v2.0.0", Success: true}, Completed: 1, Total: 2},
		{Result: updater.Result{Path: "github.com/foo/baz", OldVersion: "v1.0.0", NewVersion: "v1.1.0", Success: false, Error: "not found"}, Completed: 2, Total: 2},
		{Done: true, Completed: 2, Total: 2, Err: tidyErr},
	}}
	m := upgradeTestModel(u)
	m.selected["github.com/foo/bar"] = true
	m.selected["github.com/foo/baz"] = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	driveMsg(t, m, cmd)

	if m.screen != screenDone {
		t.Fatalf("screen = %v, want done", m.screen)
	}
	if !errors.Is(m.upgradeErr, tidyErr) {
		t.Errorf("upgradeErr = %v, want tidy error", m.upgradeErr)
	}
	view := m.View()
	for _, want := range []string{"Upgrade finished with errors", "1 succeeded", "1 failed", "not found", "network down"} {
		if !strings.Contains(view, want) {
			t.Errorf("done view missing %q: %q", want, view)
		}
	}
}

func TestUpgradeNilUpgraderShowsError(t *testing.T) {
	m := upgradeTestModel(nil)
	m.selected["github.com/foo/bar"] = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	msg := cmd()
	if _, ok := msg.(startUpgradeMsg); !ok {
		t.Fatalf("msg = %T, want startUpgradeMsg", msg)
	}
	_, _ = m.Update(msg)
	if m.screen != screenError {
		t.Errorf("screen = %v, want error", m.screen)
	}
	if m.upgradeErr == nil || !strings.Contains(m.upgradeErr.Error(), "no upgrader configured") {
		t.Errorf("upgradeErr = %v", m.upgradeErr)
	}
}

func TestUpgradingCtrlCCancelsUpgraderContext(t *testing.T) {
	u := &blockingUpgrader{ctxCh: make(chan context.Context, 1)}
	m := upgradeTestModel(u)
	m.screen = screenUpgrading

	deps := []module.Dependency{m.items[0].Dependency}
	_, cmd := m.Update(startUpgradeMsg{deps: deps})
	if cmd == nil {
		t.Fatal("startUpgradeMsg must return a wait command")
	}

	var ctx context.Context
	select {
	case ctx = <-u.ctxCh:
	case <-time.After(time.Second):
		t.Fatal("upgrader was not started")
	}

	_, quit := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if quit == nil {
		t.Fatal("ctrl+c during upgrade must return a quit command")
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("ctrl+c must cancel the upgrade context")
	}
	if m.cancel != nil {
		t.Error("cancel func should be cleared after ctrl+c")
	}
}

func TestWaitForUpgradeClosedChannelReportsError(t *testing.T) {
	m := upgradeTestModel(nil)
	ch := make(chan updater.ProgressUpdate)
	close(ch)
	msg := m.waitForUpgrade(ch)()
	progressMsg, ok := msg.(upgradeProgressMsg)
	if !ok {
		t.Fatalf("msg = %T, want upgradeProgressMsg", msg)
	}
	if !progressMsg.progress.Done {
		t.Error("closed stream must produce Done")
	}
	if progressMsg.progress.Err == nil || !strings.Contains(progressMsg.progress.Err.Error(), "closed unexpectedly") {
		t.Errorf("Err = %v", progressMsg.progress.Err)
	}
}

func TestHandleUpgradeProgressDoneCancelsAndSetsError(t *testing.T) {
	m := upgradeTestModel(nil)
	m.screen = screenUpgrading
	cancelled := false
	m.cancel = func() { cancelled = true }

	_, cmd := m.Update(upgradeProgressMsg{progress: updater.ProgressUpdate{
		Done: true,
		Err:  errors.New("tidy failed"),
	}})
	if cmd != nil {
		t.Error("Done must not return another command")
	}
	if m.screen != screenDone {
		t.Errorf("screen = %v, want done", m.screen)
	}
	if !cancelled {
		t.Error("Done must cancel the upgrade context")
	}
	if m.cancel != nil {
		t.Error("cancel func should be cleared")
	}
	if m.upgradeErr == nil || m.upgradeErr.Error() != "tidy failed" {
		t.Errorf("upgradeErr = %v", m.upgradeErr)
	}
}

func TestHandleUpgradeProgressNonDoneAppendsAndRearms(t *testing.T) {
	m := upgradeTestModel(nil)
	m.screen = screenUpgrading
	m.upgradeProgress = make(chan updater.ProgressUpdate, 1)

	_, cmd := m.Update(upgradeProgressMsg{progress: updater.ProgressUpdate{
		Result:    updater.Result{Path: "github.com/foo/bar", Success: true},
		Completed: 1,
		Total:     3,
	}})
	if cmd == nil {
		t.Fatal("non-Done update must re-arm waitForUpgrade")
	}
	if len(m.upgradeResults) != 1 || m.upgradeResults[0].Path != "github.com/foo/bar" {
		t.Errorf("upgradeResults = %+v", m.upgradeResults)
	}
	if m.upgradeTotal != 3 {
		t.Errorf("upgradeTotal = %d, want 3", m.upgradeTotal)
	}
}

func TestConfirmScreenCancelAndQuit(t *testing.T) {
	m := upgradeTestModel(&fakeUpgrader{})
	m.screen = screenConfirm
	m.confirmDeps = []int{0}

	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyEscape})
	if m.screen != screenList {
		t.Errorf("esc screen = %v, want list", m.screen)
	}

	m.screen = screenConfirm
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if m.screen != screenList {
		t.Errorf("q screen = %v, want list", m.screen)
	}

	m.screen = screenConfirm
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Error("ctrl+c on confirm must quit")
	}
}

func TestConfirmIgnoresOutOfRangeSelectionIndices(t *testing.T) {
	m := upgradeTestModel(&fakeUpgrader{})
	m.screen = screenConfirm
	m.confirmDeps = []int{0, 99, -1, 1}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("enter must start upgrade command")
	}
	msg := cmd()
	start, ok := msg.(startUpgradeMsg)
	if !ok {
		t.Fatalf("msg = %T, want startUpgradeMsg", msg)
	}
	if len(start.deps) != 2 {
		t.Fatalf("deps = %+v, want valid indices only", start.deps)
	}
	if m.upgradeTotal != 2 {
		t.Errorf("upgradeTotal = %d, want 2", m.upgradeTotal)
	}
	if m.upgradeResults != nil || m.upgradeErr != nil {
		t.Errorf("upgrade state not reset: results=%+v err=%v", m.upgradeResults, m.upgradeErr)
	}
}

func TestStartUpgradeSetsDeadlineContextAndCancelsOnDone(t *testing.T) {
	u := &fakeUpgrader{updates: []updater.ProgressUpdate{
		{Done: true, Completed: 1, Total: 1},
	}}
	m := upgradeTestModel(u)
	m.screen = screenUpgrading
	_, cmd := m.Update(startUpgradeMsg{deps: []module.Dependency{m.items[0].Dependency}})
	driveMsg(t, m, cmd)

	ctx, _ := u.recorded()
	if ctx == nil {
		t.Fatal("upgrader context missing")
	}
	if ctx.Err() == nil {
		t.Error("context should be cancelled after the upgrade completes")
	}
}
