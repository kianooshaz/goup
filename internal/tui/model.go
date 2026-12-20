package tui

import (
	"context"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/pipeline"
	"github.com/kianooshaz/goup/internal/security"
	"github.com/kianooshaz/goup/internal/updater"
)

// screen represents which screen is currently shown.
type screen int

const (
	screenLoading screen = iota
	screenList
	screenSkipped
	screenDetail
	screenConfirm
	screenUpgrading
	screenDone
	screenError
)

// SecurityMode determines how security data appears in the list.
type SecurityMode int

const (
	// SecurityOn shows badges, summary, and security-first sorting.
	SecurityOn SecurityMode = iota
	// SecurityOnly filters the list to vulnerable dependencies.
	SecurityOnly
	// SecurityOff hides all security columns and sorting.
	SecurityOff
)

// Model is the main Bubble Tea model for the goup TUI.
type Model struct {
	// items holds dependencies with available updates combined with their
	// security status. Security statuses are aligned with dependencies by
	// construction; Status is the zero value when security is disabled.
	items []security.DependencyStatus

	// selected tracks which dependencies are selected by module path, so
	// selection is independent of row position and survives filtering.
	selected map[string]bool

	// visible holds the indices into items shown on the list screen.
	visible []int
	secMode SecurityMode

	// Modules that could not be processed during discovery; shown on the
	// skipped detail screen.
	skipped []module.SkippedDependency

	// Search state: query filters visible by module path, searching is
	// true while the search input has focus.
	query     string
	searching bool

	// Detail view state: index into items shown on screenDetail.
	detailIndex int

	// UI state.
	screen   screen
	cursor   int
	topIndex int
	width    int
	height   int

	// Loading/error state.
	loadingErr   error
	loadingStage pipeline.Stage
	loadingMod   string
	loadingDone  int
	loadingTotal int
	haveResult   bool

	// Confirm screen.
	confirmDeps []int // indices of selected items for confirmation

	// Upgrade state.
	upgradeResults []updater.Result
	upgradeTotal   int
	upgradeErr     error

	// Spinner for loading state.
	spinner spinner.Model

	// Context for cancellation.
	cancel context.CancelFunc

	// Upgrader and upgrade progress channel.
	updater         Upgrader
	upgradeProgress chan updater.ProgressUpdate

	// pipelineEvents carries pipeline events (progress, then exactly one
	// terminal result or error) from the background goroutine to the UI.
	// Each message is followed by a fresh waitForPipeline command so the
	// stream keeps being drained until it closes.
	pipelineEvents <-chan pipeline.Event

	// initCmd, when set, is returned by Init once — used to launch the
	// background discovery pipeline as the program's initial command.
	initCmd tea.Cmd
}

// NewModel creates a TUI model in the loading state: the UI starts
// immediately and the pipeline fills in items via ApplyResult as discovery
// progresses in the background.
func NewModel(u Upgrader, mode SecurityMode) *Model {
	s := spinner.New()
	s.Spinner = spinner.Line
	s.Style = infoStyle

	return &Model{
		selected: make(map[string]bool),
		secMode:  mode,
		screen:   screenLoading,
		width:    defaultWidth,
		height:   defaultHeight,
		spinner:  s,
		updater:  u,
	}
}

// ApplyResult incorporates a completed pipeline result. The first result
// transitions from the loading screen to the list; later results (none in
// the current single-shot pipeline) refresh data in place.
func (m *Model) ApplyResult(res pipeline.Result) {
	m.items = res.Items
	m.skipped = res.Skipped
	if res.SecurityDisabled {
		m.secMode = SecurityOff
	}
	m.pruneSelection()
	m.haveResult = true
	m.rebuildVisible()
	m.screen = screenList
}

// SetInitCmd registers a command for Init to return on the first call.
// Used by the CLI to launch the background discovery pipeline.
func (m *Model) SetInitCmd(cmd tea.Cmd) {
	m.initCmd = cmd
}

// SetLoadingError records a fatal pipeline failure and switches to the
// error screen.
func (m *Model) SetLoadingError(err error) {
	m.loadingErr = err
	m.screen = screenError
}

// Init initializes the model.
func (m *Model) Init() tea.Cmd {
	var cmds []tea.Cmd
	if m.initCmd != nil {
		cmds = append(cmds, m.initCmd)
		m.initCmd = nil // fire once
	}
	if m.screen == screenLoading {
		cmds = append(cmds, m.spinner.Tick)
	}
	if len(cmds) == 0 {
		return nil
	}
	return tea.Batch(cmds...)
}

// Msg types for tea commands.

type pipelineProgressMsg struct {
	progress pipeline.Progress
}

type pipelineResultMsg struct {
	result pipeline.Result
}

type pipelineErrMsg struct {
	err error
}

// StartPipeline launches the discovery pipeline in the background and
// returns the command that starts delivering its events to the UI. The TUI
// renders the loading screen immediately and stays responsive.
func (m *Model) StartPipeline(p *pipeline.Pipeline, includeIndirect bool) tea.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), pipeline.Deadline)
	m.cancel = cancel

	m.pipelineEvents = p.Run(ctx, pipeline.Options{
		IncludeIndirect: includeIndirect,
		SecurityOn:      m.secMode != SecurityOff,
	})

	return m.waitForPipeline()
}

// waitForPipeline returns a command that delivers the next pipeline event.
// It is re-armed after each progress message (see Update) and returns nil
// once the stream is closed.
func (m *Model) waitForPipeline() tea.Cmd {
	events := m.pipelineEvents
	if events == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-events
		if !ok {
			return nil
		}
		switch ev.Kind {
		case pipeline.EventProgress:
			return pipelineProgressMsg{progress: ev.Progress}
		case pipeline.EventResult:
			return pipelineResultMsg{result: ev.Result}
		case pipeline.EventError:
			return pipelineErrMsg{err: ev.Err}
		}
		return nil
	}
}

// Update handles all message types and state transitions.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyMsg:
		return m.handleKeyMsg(msg)

	case spinner.TickMsg:
		// Keep the spinner animating on the loading screen.
		if m.screen == screenLoading {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
		return m, nil

	case pipelineProgressMsg:
		m.loadingStage = msg.progress.Stage
		m.loadingMod = msg.progress.Module
		m.loadingDone = msg.progress.Done
		m.loadingTotal = msg.progress.Total
		// Re-arm the reader: the pipeline sends many progress events before
		// its single terminal event, so stopping here would strand the run
		// on the loading screen.
		return m, m.waitForPipeline()

	case pipelineResultMsg:
		m.ApplyResult(msg.result)
		return m, nil

	case pipelineErrMsg:
		m.SetLoadingError(msg.err)
		return m, nil

	case startUpgradeMsg:
		return m.startUpgrade(msg.deps)

	case upgradeProgressMsg:
		return m.handleUpgradeProgress(msg.progress)
	}

	return m, nil
}

// View renders the current screen.
func (m *Model) View() string {
	switch m.screen {
	case screenLoading:
		return m.loadingView()
	case screenList:
		return m.listView()
	case screenSkipped:
		return m.skippedView()
	case screenDetail:
		return m.detailView()
	case screenConfirm:
		return m.confirmView()
	case screenUpgrading:
		return m.upgradingView()
	case screenDone:
		return m.doneView()
	case screenError:
		return m.errorView()
	}
	return ""
}
