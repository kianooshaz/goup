package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// listView renders the main dependency list.
func (m *Model) listView() string {
	var b strings.Builder

	// Title.
	b.WriteString(titleStyle.Render("\n  goup — Go dependency updater"))
	b.WriteString("\n\n")

	// Search input line while search mode is active.
	if m.searching {
		b.WriteString(fmt.Sprintf("  %s %s█\n",
			infoStyle.Render("Search:"),
			m.query))
		b.WriteString("\n")
	} else if m.query != "" {
		// A kept filter from a previous search (Enter exits search mode
		// without clearing).
		b.WriteString(fmt.Sprintf("  %s %s  %s\n",
			dimmedStyle.Render("Filter:"),
			m.query,
			dimmedStyle.Render(fmt.Sprintf("(%d match%s)", len(m.visible), plural(len(m.visible))))))
	}

	// Subtitle and security summary.
	updatesCount := len(m.visible)
	if !m.searchActive() {
		label := fmt.Sprintf("%d updates available", updatesCount)
		if m.secMode == SecurityOnly {
			label = fmt.Sprintf("%d vulnerable %s", updatesCount, pluralWord(updatesCount, "dependency", "dependencies"))
		}
		b.WriteString(subtitleStyle.Render("  " + label))
		b.WriteString("\n")
	}
	switch {
	case m.secMode == SecurityOff:
		b.WriteString(dimmedStyle.Render("  security check disabled (--no-security)") + "\n")
	case m.hasSecurityData():
		if summary := Summarize(m.items); summary.HasIssues() {
			b.WriteString("  " + summary.Render() + "\n")
		}
	}
	b.WriteString("\n")

	// Empty result state: no matches at all.
	if len(m.visible) == 0 {
		// A skipped count is surfaced in every empty state so absence is
		// never mistaken for a clean result.
		writeSkipped := func() {
			if n := len(m.skipped); n > 0 {
				b.WriteString(fmt.Sprintf("  %s %d dependencies skipped (%s for details)\n",
					warningStyle.Render("⚠"), n, infoStyle.Render("s")))
			}
		}

		switch {
		case m.searchActive():
			// A search or kept filter matched nothing.
			b.WriteString(dimmedStyle.Render("  No dependencies found.") + "\n\n")
			b.WriteString(fmt.Sprintf("  %s %s\n",
				infoStyle.Render("Esc"),
				dimmedStyle.Render("Clear search")))
		case m.secMode == SecurityOnly && m.haveResult:
			// --security with an empty list. A clean result can only be
			// claimed when every check actually completed: dependencies whose
			// check failed are filtered out of this view, so "nothing shown"
			// must not be read as "nothing vulnerable" when the database was
			// unreachable.
			summary := Summarize(m.items)
			switch {
			case summary.FailedChecks > 0:
				b.WriteString(warningStyle.Render(fmt.Sprintf(
					"  ⚠ No confirmed vulnerabilities, but %d %s could not be checked.",
					summary.FailedChecks,
					pluralWord(summary.FailedChecks, "dependency", "dependencies"))) + "\n")
				b.WriteString(dimmedStyle.Render(
					"    Run without --security to see every dependency and the failures.") + "\n")
			default:
				b.WriteString(successStyle.Render("  ✓ No vulnerable dependencies among the available updates.") + "\n")
			}
			writeSkipped()
		case m.haveResult:
			// Nothing filtered, so everything is already current.
			b.WriteString(successStyle.Render("  ✓ All dependencies are up to date.") + "\n")
			writeSkipped()
		default:
			b.WriteString(dimmedStyle.Render("  No dependencies found.") + "\n")
		}
		return appStyle.Render(b.String())
	}

	// Column headers, aligned with renderItem's cells: the dependency
	// column accounts for the two-cell checkbox prefix, and an empty cell
	// stands in for the version arrow.
	columns := fmt.Sprintf("  %s %s %s %s %s",
		padRight("Dependency", depColumnWidth+2),
		padRight("Current", versionColumnWidth),
		" ",
		padRight("Latest", versionColumnWidth),
		padRight("Type", depTypeColumnWidth))
	if m.hasSecurityData() {
		columns += "  Security"
	}
	b.WriteString(dimmedStyle.Render(columns))
	b.WriteString("\n")
	b.WriteString(dimmedStyle.Render(strings.Repeat("─", max(m.width-4, 50))))
	b.WriteString("\n")

	// Dependency list with viewport.
	visibleHeight := m.listHeight()
	end := m.topIndex + visibleHeight
	if end > len(m.visible) {
		end = len(m.visible)
	}

	for row := m.topIndex; row < end; row++ {
		depIdx := m.visible[row]
		b.WriteString(m.renderItem(depIdx, row == m.cursor))
		b.WriteString("\n")
	}

	// Footer.
	b.WriteString("\n")

	// Match count while searching, subtle and non-intrusive.
	if m.searching {
		b.WriteString(fmt.Sprintf("  %s\n",
			dimmedStyle.Render(fmt.Sprintf("%d of %d dependencies match",
				len(m.visible), len(m.items)))))
	}

	// Selection count.
	selectedCount := len(m.selectedIndices())
	switch {
	case selectedCount == 0:
		b.WriteString(fmt.Sprintf("  %s no dependencies selected\n", dimmedStyle.Render("○")))
	case m.secMode == SecurityOnly:
		b.WriteString(fmt.Sprintf("  %s %d selected (%s)\n",
			infoStyle.Render("●"), selectedCount,
			dimmedStyle.Render("vulnerable dependencies")))
	default:
		b.WriteString(fmt.Sprintf("  %s %d selected\n", infoStyle.Render("●"), selectedCount))
	}

	// Skipped-dependency count so absence is never mistaken for a clean
	// result. "s" opens the detail list.
	if n := len(m.skipped); n > 0 {
		b.WriteString(fmt.Sprintf("  %s %d dependencies skipped (%s for details)\n",
			warningStyle.Render("⚠"), n, infoStyle.Render("s")))
	}

	// Help bar.
	b.WriteString("\n")
	b.WriteString(m.renderHelp())

	if m.topIndex > 0 || end < len(m.visible) {
		b.WriteString(fmt.Sprintf("\n  %s", dimmedStyle.Render(fmt.Sprintf(
			"Showing %d-%d of %d", m.topIndex+1, end, len(m.visible)))))
	}

	return appStyle.Render(b.String())
}

// renderItem renders a single dependency line.
func (m *Model) renderItem(depIdx int, isCursor bool) string {
	item := m.items[depIdx]
	dep := item.Dependency
	selected := m.isSelected(depIdx)

	// Checkbox.
	checkbox := checkboxEmpty
	if selected {
		checkbox = checkboxSelected
	}

	// Dependency type label.
	depType := "direct"
	depTypeStyle := dimmedStyle
	if dep.Indirect {
		depType = "indirect"
		depTypeStyle = mutedStyle
	}

	// Security column. Rendered only when statuses are present, matching the
	// header, so the columns can never disagree about its presence.
	secCol := ""
	if m.hasSecurityData() {
		secCol = "  " + securityColumn(item)
		if note := fixNote(item); note != "" {
			secCol += "  " + note
		}
	}

	// Build the line. Columns are padded by display width, not byte count,
	// so long or non-ASCII module paths cannot shift the columns after them.
	line := fmt.Sprintf("  %s %s %s %s %s %s%s",
		checkbox,
		padRight(dep.Path, depColumnWidth),
		padRight(dep.CurrentVersion, versionColumnWidth),
		versionArrow,
		padRight(dep.LatestVersion, versionColumnWidth),
		depTypeStyle.Render(padRight(depType, depTypeColumnWidth)),
		secCol,
	)

	style := itemStyle
	if selected {
		style = selectedItemStyle
	}
	if isCursor {
		line = cursorStyle.Render(line)
		return style.Render(line)
	}

	return style.Render(line)
}

// padRight pads s with spaces to width display cells. It measures with
// lipgloss.Width so multi-byte and wide characters do not over-pad; strings
// already at or beyond width are returned unchanged, and one trailing space
// always separates a long value from the next column.
func padRight(s string, width int) string {
	if gap := width - lipgloss.Width(s); gap > 0 {
		return s + strings.Repeat(" ", gap)
	}
	return s + " "
}

// renderHelp shows the keyboard shortcuts. Bindings adapt to mode:
// security-related keys are hidden when disabled, and search mode swaps
// the footer for its own control hints.
func (m *Model) renderHelp() string {
	if m.searching {
		return strings.Join([]string{
			fmt.Sprintf("%s %s", infoStyle.Render("Type"), dimmedStyle.Render("Search")),
			fmt.Sprintf("%s %s", infoStyle.Render("↑/↓"), dimmedStyle.Render("Navigate")),
			fmt.Sprintf("%s %s", infoStyle.Render("Space"), dimmedStyle.Render("Select")),
			fmt.Sprintf("%s %s", infoStyle.Render("Enter"), dimmedStyle.Render("Apply")),
			fmt.Sprintf("%s %s", infoStyle.Render("Esc"), dimmedStyle.Render("Clear")),
		}, "  ")
	}

	k := keyMap{}
	bindings := k.help()
	// Hide the security-details hint whenever there is no security data to
	// show (--no-security, or a pipeline that reported the check disabled).
	if !m.hasSecurityData() {
		filtered := bindings[:0]
		for _, b := range bindings {
			if b.key != keyDetails {
				filtered = append(filtered, b)
			}
		}
		bindings = filtered
	}
	var parts []string
	for _, b := range bindings {
		parts = append(parts, fmt.Sprintf("%s %s",
			infoStyle.Render(b.key),
			dimmedStyle.Render(b.desc)))
	}
	return strings.Join(parts, "  ")
}

// plural returns "" for 1 and "es" otherwise, for match counts.
func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "es"
}

// pluralWord picks the singular or plural word for a count.
func pluralWord(n int, singular, pluralForm string) string {
	if n == 1 {
		return singular
	}
	return pluralForm
}
