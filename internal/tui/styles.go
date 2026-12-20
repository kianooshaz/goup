package tui

import (
	"github.com/charmbracelet/lipgloss"

	"github.com/kianooshaz/goup/internal/security"
)

// Layout and column constants, measured in display cells.
const (
	defaultWidth       = 80
	defaultHeight      = 24
	listChromeHeight   = 10 // lines above/below the scrollable rows
	minListHeight      = 10
	depColumnWidth     = 42
	versionColumnWidth = 12
	depTypeColumnWidth = 8 // widest label is "indirect"
)

var (
	// App styles.
	appStyle = lipgloss.NewStyle().
			Padding(0, 1)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FAFAFA"))

	subtitleStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#888888"))

	// List item styles.
	itemStyle = lipgloss.NewStyle().
			Padding(0, 2, 0, 0)

	selectedItemStyle = lipgloss.NewStyle().
				Padding(0, 2, 0, 0).
				Foreground(lipgloss.Color("#00FF00"))

	cursorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#333333"))

	// Success / error styles.
	successStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00FF00"))

	errorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FF0000"))

	warningStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFA500"))

	infoStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00BFFF"))

	mutedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#666666"))

	dimmedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#555555"))

	// Selected checkbox.
	checkboxSelected = "◉"
	checkboxEmpty    = "◯"

	// Version arrow.
	versionArrow = "→"

	// Status markers.
	markerSuccess = "✓"
	markerError   = "✗"
	markerSkipped = "○"
	markerPending = "⟳"

	// severityPalette maps each severity to its badge icon and color. The
	// list row shows only the worst issue of a dependency; the detail view
	// breaks it down.
	severityPalette = map[security.Severity]struct {
		icon  string
		color lipgloss.Color
	}{
		security.SeverityCritical: {icon: "🔴", color: lipgloss.Color("#FF3B30")},
		security.SeverityHigh:     {icon: "🟠", color: lipgloss.Color("#FF9500")},
		security.SeverityMedium:   {icon: "🟡", color: lipgloss.Color("#FFD60A")},
		security.SeverityLow:      {icon: "🔵", color: lipgloss.Color("#0A84FF")},
	}
)

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
