package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/kianooshaz/goup/internal/module"
)

// Logical key names shared by handlers and the help bar.
const (
	keyUp        = "up"
	keyDown      = "down"
	keyK         = "k"
	keyJ         = "j"
	keySpace     = " "
	keyEnter     = "enter"
	keyEsc       = "esc"
	keyCtrlC     = "ctrl+c"
	keyCtrlH     = "ctrl+h"
	keyBackspace = "backspace"
	keyQuit      = "q"
	keySearch    = "/"
	keyAll       = "a"
	keyNone      = "n"
	keyDetails   = "d"
	keySkipped   = "s"
)

// keyBinding is one entry in the help bar.
type keyBinding struct {
	key  string
	desc string
}

// keyMap defines all help-bar key bindings used in the TUI.
type keyMap struct{}

func (k keyMap) help() []keyBinding {
	return []keyBinding{
		{key: "↑/↓", desc: "Navigate"},
		{key: "j/k", desc: "Navigate"},
		{key: keySpace, desc: "Select"},
		{key: keyAll, desc: "All"},
		{key: keyNone, desc: "None"},
		{key: keySearch, desc: "Search"},
		{key: keyDetails, desc: "Security details"},
		{key: keySkipped, desc: "Skipped"},
		{key: keyEnter, desc: "Upgrade"},
		{key: keyQuit + "/" + keyEsc, desc: "Quit"},
	}
}

// handleKeyMsg processes keyboard input based on the current screen.
func (m *Model) handleKeyMsg(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.screen {
	case screenLoading:
		// Allow quitting while loading; everything else is ignored so the
		// phase completes undisturbed.
		switch msg.String() {
		case keyQuit, keyEsc, keyCtrlC:
			if m.cancel != nil {
				m.cancel()
			}
			return m, tea.Quit
		}
		return m, nil
	case screenList:
		return m.handleListKey(msg)
	case screenSkipped:
		return m.handleSkippedKey(msg)
	case screenDetail:
		return m.handleDetailKey(msg)
	case screenConfirm:
		return m.handleConfirmKey(msg)
	case screenDone, screenError:
		return m.handleDoneKey(msg)
	case screenUpgrading:
		// Ctrl+C cancels the running upgrade and quits. Other keys are
		// ignored while the upgrade runs.
		if msg.String() == keyCtrlC {
			if m.cancel != nil {
				m.cancel()
				m.cancel = nil
			}
			return m, tea.Quit
		}
		return m, nil
	}
	return m, nil
}

// handleSkippedKey processes input on the skipped-dependencies screen.
func (m *Model) handleSkippedKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case keyCtrlC:
		return m, tea.Quit
	case keyQuit, keyEsc, keySkipped, keyEnter:
		m.screen = screenList
		return m, nil
	}
	return m, nil
}

// handleDetailKey processes input on the security detail screen.
func (m *Model) handleDetailKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case keyCtrlC:
		return m, tea.Quit
	case keyQuit, keyEsc, keyDetails, keyEnter:
		m.screen = screenList
		return m, nil
	}
	return m, nil
}

// handleListKey processes keyboard input on the list screen. While the
// search input has focus, all keys are handled by handleSearchKey instead.
func (m *Model) handleListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.searching {
		return m.handleSearchKey(msg)
	}

	switch msg.String() {
	case keySearch:
		m.enterSearch()
		return m, nil

	case keyQuit:
		return m, tea.Quit

	case keyEsc:
		// Esc with an active (kept) filter clears it; with no filter it
		// quits as before.
		if m.query != "" {
			m.setQuery("")
			return m, nil
		}
		return m, tea.Quit

	case keyUp, keyK:
		if m.cursor > 0 {
			m.cursor--
			m.ensureCursorVisible()
		}

	case keyDown, keyJ:
		if m.cursor < len(m.visible)-1 {
			m.cursor++
			m.ensureCursorVisible()
		}

	case keySpace:
		m.toggleSelection(m.cursor)

	case keyAll:
		m.selectAll()

	case keyNone:
		m.selectNone()

	case keyDetails:
		// Security details only exist when the check ran and its statuses
		// are present.
		if len(m.visible) > 0 && m.hasSecurityData() {
			m.detailIndex = m.visible[m.cursor]
			m.screen = screenDetail
		}

	case keySkipped:
		if len(m.skipped) > 0 {
			m.screen = screenSkipped
		}

	case keyEnter:
		return m.handleEnter()

	case keyCtrlC:
		return m, tea.Quit
	}
	return m, nil
}

// handleConfirmKey processes input on the confirmation screen.
func (m *Model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case keyQuit, keyEsc:
		// Go back to list.
		m.screen = screenList
		return m, nil

	case keyEnter:
		// Proceed with upgrade.
		deps := make([]module.Dependency, 0, len(m.confirmDeps))
		for _, idx := range m.confirmDeps {
			if idx >= 0 && idx < len(m.items) {
				deps = append(deps, m.items[idx].Dependency)
			}
		}
		m.screen = screenUpgrading
		m.upgradeTotal = len(deps)
		m.upgradeResults = nil
		m.upgradeErr = nil
		return m, func() tea.Msg {
			return startUpgradeMsg{deps: deps}
		}

	case keyCtrlC:
		return m, tea.Quit
	}
	return m, nil
}

// handleDoneKey processes input on the done/error screen.
func (m *Model) handleDoneKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case keyQuit, keyEsc, keyEnter, keyCtrlC:
		return m, tea.Quit
	}
	return m, nil
}

// handleEnter transitions to the confirmation screen when something is
// selected.
func (m *Model) handleEnter() (tea.Model, tea.Cmd) {
	selected := m.selectedIndices()
	if len(selected) == 0 {
		return m, nil // No selection; do nothing.
	}

	m.confirmDeps = selected
	m.screen = screenConfirm
	return m, nil
}
