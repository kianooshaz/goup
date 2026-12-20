package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/kianooshaz/goup/internal/security"
)

// detailView renders the full security detail screen for one dependency:
// every vulnerability individually, with affected ranges and the fix
// assessment. Keyed with "d" from the list; Esc returns. The list key
// handler only opens this screen when security data is present, so the
// out-of-range branch is a defensive guard rather than a reachable state.
func (m *Model) detailView() string {
	if !m.hasSecurityData() || m.detailIndex < 0 || m.detailIndex >= len(m.items) {
		return appStyle.Render(titleStyle.Render("\n  Security details") +
			"\n\n" +
			dimmedStyle.Render("  No security information available for this dependency.") +
			fmt.Sprintf("\n\n  %s  %s\n", infoStyle.Render("Esc/d"), dimmedStyle.Render("Back")))
	}
	item := m.items[m.detailIndex]
	dep := item.Dependency

	var b strings.Builder
	b.WriteString(titleStyle.Render("\n  Security details"))
	b.WriteString("\n\n")

	b.WriteString(fmt.Sprintf("  %s\n", dep.Path))
	b.WriteString(fmt.Sprintf("  %s %s\n",
		dimmedStyle.Render("Current version:"),
		dep.CurrentVersion))

	if dep.Indirect {
		b.WriteString(fmt.Sprintf("  %s\n", dimmedStyle.Render("indirect dependency")))
	}
	b.WriteString("\n")

	switch {
	case !item.Status.CheckedOK():
		reason := "The vulnerability database could not be reached."
		if item.Status.Err != nil {
			reason = item.Status.Err.Error()
		}
		b.WriteString(warningStyle.Render("  ⚠ Security information unavailable") + "\n\n")
		b.WriteString(dimmedStyle.Render("  "+reason) + "\n")
	case len(item.Status.Vulnerabilities) == 0:
		b.WriteString(successStyle.Render("  ✓ No known vulnerabilities") + "\n")
	default:
		for i, v := range item.Status.Vulnerabilities {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString("  " + severityBadge(v.Severity, 1) + "  " + v.ID + "\n")
			if v.Summary != "" {
				b.WriteString(dimmedStyle.Render("  "+wrapText(v.Summary, m.width-6, 4)) + "\n")
			}
			if v.FixedIn != "" {
				b.WriteString(fmt.Sprintf("  %s %s\n", dimmedStyle.Render("Fixed in:"), successStyle.Render(v.FixedIn)))
			} else {
				b.WriteString(fmt.Sprintf("  %s %s\n", dimmedStyle.Render("Fixed in:"), warningStyle.Render("no fixed version known")))
			}
			if v.MoreInfoURL != "" {
				b.WriteString(fmt.Sprintf("  %s %s\n", dimmedStyle.Render("More info:"), v.MoreInfoURL))
			}
		}

		b.WriteString("\n")
		b.WriteString(fmt.Sprintf("  %s %s\n",
			dimmedStyle.Render("Available upgrade:"),
			dep.LatestVersion))

		switch item.Fix {
		case security.FixResolved:
			b.WriteString(successStyle.Render("  ✓ Upgrading this dependency resolves the known vulnerabilities.") + "\n")
		case security.FixPartial:
			b.WriteString(warningStyle.Render("  ⚠ Upgrading fixes some, but not all, known vulnerabilities.") + "\n")
		case security.FixUnresolved:
			b.WriteString(warningStyle.Render("  ⚠ Upgrading does not fix the known vulnerabilities.") + "\n")
		case security.FixNoneAvailable:
			b.WriteString(warningStyle.Render("  ⚠ No fixed version is known yet.") + "\n")
		default:
			b.WriteString(dimmedStyle.Render("  ? Unable to determine whether the upgrade fixes these issues.") + "\n")
		}
	}

	b.WriteString(fmt.Sprintf("\n  %s  %s\n",
		infoStyle.Render("Esc/d"),
		dimmedStyle.Render("Back"),
	))
	return appStyle.Render(b.String())
}

// wrapText hard-wraps s to width display cells, indenting continuation
// lines by indent spaces. Words longer than width are not broken.
func wrapText(s string, width, indent int) string {
	if width <= indent+8 {
		return s
	}
	avail := width - indent
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		switch {
		case cur == "":
			cur = w
		case lipgloss.Width(cur)+1+lipgloss.Width(w) <= avail:
			cur += " " + w
		default:
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	pad := strings.Repeat(" ", indent)
	for i := range lines {
		if i > 0 {
			lines[i] = pad + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}
