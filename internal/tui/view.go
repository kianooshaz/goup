package tui

import (
	"fmt"
	"strings"
)

// loadingView shows the spinner, the current operation, and progress so
// the user always knows whether goup is working, waiting, or finished.
func (m *Model) loadingView() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render("\n  goup — Go dependency updater"))
	b.WriteString("\n\n")

	b.WriteString(fmt.Sprintf("  %s %s\n", m.spinner.View(), infoStyle.Render(m.loadingStage.String())))

	// Detail line: the module being checked, plus numeric progress when
	// the total is known.
	if m.loadingMod != "" {
		b.WriteString(fmt.Sprintf("  %s Checking %s\n",
			dimmedStyle.Render("·"), m.loadingMod))
	}
	if m.loadingTotal > 0 {
		b.WriteString(fmt.Sprintf("  %s %d of %d\n",
			dimmedStyle.Render("·"), m.loadingDone, m.loadingTotal))
	}

	b.WriteString(fmt.Sprintf("\n  %s\n", dimmedStyle.Render("q Cancel")))
	return appStyle.Render(b.String())
}

// skippedView lists modules that could not be processed during discovery.
func (m *Model) skippedView() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render("\n  Skipped dependencies"))
	b.WriteString("\n\n")

	if len(m.skipped) == 0 {
		b.WriteString(successStyle.Render("  ✓ Nothing was skipped") + "\n")
	}

	for _, s := range m.skipped {
		b.WriteString(fmt.Sprintf("  %s %s\n", warningStyle.Render("⚠"), s.Path))
		reason := "unknown reason"
		if s.Reason != nil {
			reason = s.Reason.Error()
		}
		b.WriteString(fmt.Sprintf("    %s %s\n", dimmedStyle.Render("reason:"), dimmedStyle.Render(reason)))
	}

	b.WriteString(fmt.Sprintf("\n  %s  %s\n",
		infoStyle.Render("Esc/s"),
		dimmedStyle.Render("Back"),
	))
	return appStyle.Render(b.String())
}

// confirmView shows the confirmation screen.
func (m *Model) confirmView() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render("\n  Upgrade dependencies"))
	b.WriteString("\n\n")

	b.WriteString(fmt.Sprintf("  %s\n\n", infoStyle.Render(fmt.Sprintf(
		"%d dependencies selected", len(m.confirmDeps)))))

	for _, idx := range m.confirmDeps {
		if idx < 0 || idx >= len(m.items) {
			continue
		}
		dep := m.items[idx].Dependency
		b.WriteString(fmt.Sprintf("  %s\n", dep.Path))
		b.WriteString(fmt.Sprintf("    %s %s %s %s\n",
			dimmedStyle.Render(dep.CurrentVersion),
			versionArrow,
			successStyle.Render(dep.LatestVersion),
			dimmedStyle.Render("("+dep.UpdateType.String()+")"),
		))
	}

	b.WriteString("\n")
	b.WriteString(dimmedStyle.Render("  The resulting go.mod may include additional changes due to Go's module graph resolution."))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("  %s  %s\n",
		successStyle.Render("Enter"),
		dimmedStyle.Render("Upgrade"),
	))
	b.WriteString(fmt.Sprintf("  %s  %s\n",
		infoStyle.Render("Esc"),
		dimmedStyle.Render("Cancel"),
	))

	return appStyle.Render(b.String())
}

// upgradingView shows progress during the upgrade.
func (m *Model) upgradingView() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render("\n  Upgrading dependencies..."))
	b.WriteString("\n\n")

	// Show results so far.
	for _, r := range m.upgradeResults {
		marker := markerSuccess
		style := successStyle
		if !r.Success {
			marker = markerError
			style = errorStyle
		}
		b.WriteString(fmt.Sprintf("  %s %s\n",
			style.Render(marker),
			r.Path,
		))
		if !r.Success && r.Error != "" {
			b.WriteString(fmt.Sprintf("    %s\n", errorStyle.Render(r.Error)))
		}
	}

	// Show pending count.
	pending := m.upgradeTotal - len(m.upgradeResults)
	for i := 0; i < pending && i < 5; i++ {
		b.WriteString(fmt.Sprintf("  %s %s\n",
			dimmedStyle.Render(markerPending),
			dimmedStyle.Render("pending..."),
		))
	}
	if pending > 5 {
		b.WriteString(fmt.Sprintf("  %s\n",
			dimmedStyle.Render(fmt.Sprintf("  ... and %d more", pending-5))))
	}

	b.WriteString(fmt.Sprintf("\n  %s\n",
		infoStyle.Render(fmt.Sprintf("%d / %d completed", len(m.upgradeResults), m.upgradeTotal))))

	// Running go mod tidy?
	if len(m.upgradeResults) == m.upgradeTotal && m.upgradeTotal > 0 {
		b.WriteString(fmt.Sprintf("\n  %s Running go mod tidy...\n", dimmedStyle.Render(markerPending)))
	}

	return appStyle.Render(b.String())
}

// doneView shows the final upgrade results.
func (m *Model) doneView() string {
	var b strings.Builder

	if m.upgradeErr != nil {
		b.WriteString(titleStyle.Render("\n  Upgrade finished with errors"))
		b.WriteString("\n\n")
	} else {
		b.WriteString(titleStyle.Render("\n  ✓ Upgrade completed"))
		b.WriteString("\n\n")
	}

	// Show all results.
	var succeeded, failed int
	for _, r := range m.upgradeResults {
		if r.Success {
			succeeded++
			b.WriteString(fmt.Sprintf("  %s %s\n",
				successStyle.Render(markerSuccess),
				r.Path,
			))
			b.WriteString(fmt.Sprintf("    %s %s %s\n",
				dimmedStyle.Render(r.OldVersion),
				versionArrow,
				successStyle.Render(r.NewVersion),
			))
		} else {
			failed++
			b.WriteString(fmt.Sprintf("  %s %s\n",
				errorStyle.Render(markerError),
				r.Path,
			))
			if r.Error != "" {
				b.WriteString(fmt.Sprintf("    %s\n", errorStyle.Render(r.Error)))
			}
		}
	}

	skipped := m.upgradeTotal - succeeded - failed
	if skipped > 0 {
		b.WriteString(fmt.Sprintf("  %s %d additional skipped\n",
			dimmedStyle.Render(markerSkipped), skipped))
	}

	// Summary.
	b.WriteString("\n")
	b.WriteString(dimmedStyle.Render(fmt.Sprintf(
		"%d succeeded", succeeded)))
	if failed > 0 {
		b.WriteString(fmt.Sprintf("  %s",
			errorStyle.Render(fmt.Sprintf("%d failed", failed))))
	}
	if skipped > 0 {
		b.WriteString(fmt.Sprintf("  %s",
			dimmedStyle.Render(fmt.Sprintf("%d skipped", skipped))))
	}

	if m.upgradeErr != nil {
		b.WriteString(fmt.Sprintf("\n\n  %s\n", errorStyle.Render(m.upgradeErr.Error())))
	}

	b.WriteString(fmt.Sprintf("\n\n  %s  %s\n",
		infoStyle.Render("q/Esc/Enter"),
		dimmedStyle.Render("Quit"),
	))

	return appStyle.Render(b.String())
}

// errorView shows an unexpected error.
func (m *Model) errorView() string {
	var b strings.Builder
	b.WriteString(errorStyle.Render("\n  ✗ Error"))
	b.WriteString("\n\n")
	if m.loadingErr != nil {
		b.WriteString(fmt.Sprintf("  %s\n", m.loadingErr.Error()))
	}

	b.WriteString(fmt.Sprintf("\n  %s  %s\n",
		infoStyle.Render("q/Esc"),
		dimmedStyle.Render("Quit"),
	))
	return appStyle.Render(b.String())
}
