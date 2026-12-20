package tui

import (
	"context"
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/updater"
)

// upgradeDeadline bounds the whole upgrade phase (all go get calls plus go
// mod tidy) so a stuck network command cannot hang the UI forever.
const upgradeDeadline = 10 * time.Minute

// Upgrader is the upgrade runner the TUI drives.
type Upgrader interface {
	Upgrade(ctx context.Context, deps []module.Dependency, progress chan<- updater.ProgressUpdate)
}

// startUpgradeMsg triggers the upgrade process.
type startUpgradeMsg struct {
	deps []module.Dependency
}

// upgradeProgressMsg carries one progress update from the upgrade goroutine.
type upgradeProgressMsg struct {
	progress updater.ProgressUpdate
}

// startUpgrade begins the upgrade process by launching a goroutine.
func (m *Model) startUpgrade(deps []module.Dependency) (tea.Model, tea.Cmd) {
	if m.updater == nil {
		m.upgradeErr = fmt.Errorf("no upgrader configured")
		m.screen = screenError
		return m, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), upgradeDeadline)
	m.cancel = cancel

	progress := make(chan updater.ProgressUpdate, 10)
	m.upgradeProgress = progress

	go m.updater.Upgrade(ctx, deps, progress)

	return m, m.waitForUpgrade(progress)
}

// waitForUpgrade returns a command that reads from the progress channel.
func (m *Model) waitForUpgrade(progress <-chan updater.ProgressUpdate) tea.Cmd {
	return func() tea.Msg {
		p, ok := <-progress
		if !ok {
			// The updater closed the channel: it should already have sent a
			// Done message, so reaching this means the stream was cut short.
			return upgradeProgressMsg{
				progress: updater.ProgressUpdate{
					Done: true,
					Err:  fmt.Errorf("upgrade stream closed unexpectedly"),
				},
			}
		}
		return upgradeProgressMsg{progress: p}
	}
}

// handleUpgradeProgress processes a progress update from the upgrade goroutine.
func (m *Model) handleUpgradeProgress(p updater.ProgressUpdate) (tea.Model, tea.Cmd) {
	if p.Done {
		if m.cancel != nil {
			m.cancel()
			m.cancel = nil
		}
		if p.Err != nil {
			m.upgradeErr = p.Err
		}
		m.screen = screenDone
		return m, nil
	}

	m.upgradeResults = append(m.upgradeResults, p.Result)
	m.upgradeTotal = p.Total

	// Read the next message.
	return m, m.waitForUpgrade(m.upgradeProgress)
}
