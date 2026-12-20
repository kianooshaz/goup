package tui

import (
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/kianooshaz/goup/internal/security"
)

// severityBadge renders "🔴 CRITICAL"-style text for a severity. For
// SeverityNone it renders a quiet checkmark; for SeverityUnknown a dimmed
// question mark. Multiple vulnerabilities get a count, e.g. "🔴 HIGH (3)".
func severityBadge(sev security.Severity, count int) string {
	if sev == security.SeverityNone {
		return dimmedStyle.Render("✓")
	}
	if sev == security.SeverityUnknown {
		return mutedStyle.Render("⚪ UNKNOWN")
	}

	badge, ok := severityPalette[sev]
	if !ok {
		return mutedStyle.Render("⚪ UNKNOWN")
	}

	label := sev.String()
	if count > 1 {
		label = fmt.Sprintf("%s (%d)", label, count)
	}
	style := lipgloss.NewStyle().Foreground(badge.color)
	return style.Render(badge.icon + " " + label)
}

// severityBadgeCompact renders just "🔴 1" — the icon plus a count — for
// the header summary line where the full label would be too wide.
func severityBadgeCompact(sev security.Severity, count int) string {
	badge, ok := severityPalette[sev]
	if !ok {
		return mutedStyle.Render(fmt.Sprintf("⚪ %d", count))
	}
	return lipgloss.NewStyle().Foreground(badge.color).Render(
		fmt.Sprintf("%s %d", badge.icon, count))
}

// securityColumn renders the security column for a dependency row,
// including the reachability/known-vulnerability qualifier:
//
//	🔴 HIGH  reachable          (deep scan ran — future use)
//	🔴 HIGH  known vulnerability (lightweight scan — always in v1)
func securityColumn(item security.DependencyStatus) string {
	st := item.Status

	if !st.Checked {
		// Check failed or was skipped (private module). Never render this
		// as "secure".
		reason := "security check failed"
		if errors.Is(st.Err, security.ErrPrivateModule) {
			reason = "private module: not checked"
		}
		return warningStyle.Render("⚠ " + reason)
	}

	if len(st.Vulnerabilities) == 0 {
		return severityBadge(st.Severity, 0)
	}

	badge := severityBadge(st.Severity, len(st.Vulnerabilities))
	// v1 always uses the lightweight scan, so reachability is unknown and
	// we say "known vulnerability" rather than implying exploitability was
	// verified. A deep govulncheck pass would swap in Reachability labels.
	if st.Reachability != security.ReachabilityUnknown {
		return badge + dimmedStyle.Render("  "+st.Reachability.String())
	}
	return badge
}

// fixNote renders a short remediation hint for the row, only when it adds
// signal beyond the badge (i.e. when there are vulnerabilities).
func fixNote(item security.DependencyStatus) string {
	if !item.Status.CheckedOK() || len(item.Status.Vulnerabilities) == 0 {
		return ""
	}
	switch item.Fix {
	case security.FixResolved:
		return successStyle.Render("✓ fixed by upgrade")
	case security.FixPartial:
		return warningStyle.Render("⚠ partially fixed by upgrade")
	case security.FixUnresolved:
		return warningStyle.Render("⚠ upgrade does not fix")
	case security.FixNoneAvailable:
		return warningStyle.Render("⚠ no fix available")
	default:
		return ""
	}
}

// SecuritySummary aggregates the headline numbers for the list header:
// how many dependencies are vulnerable, broken down by severity.
type SecuritySummary struct {
	// TotalVulnerable is the number of dependencies with at least one
	// confirmed vulnerability.
	TotalVulnerable int
	// BySeverity counts vulnerable dependencies per severity.
	BySeverity map[security.Severity]int
	// FailedChecks counts dependencies whose security check could not be
	// performed (network failure, private module).
	FailedChecks int
}

// Summarize aggregates dependency statuses into a SecuritySummary.
func Summarize(items []security.DependencyStatus) SecuritySummary {
	s := SecuritySummary{BySeverity: make(map[security.Severity]int)}
	for _, it := range items {
		if !it.Status.CheckedOK() {
			s.FailedChecks++
			continue
		}
		if len(it.Status.Vulnerabilities) > 0 {
			s.TotalVulnerable++
			s.BySeverity[it.Status.Severity]++
		}
	}
	return s
}

// HasIssues reports whether the summary warrants a headline line.
func (s SecuritySummary) HasIssues() bool {
	return s.TotalVulnerable > 0 || s.FailedChecks > 0
}

// Render produces the compact header summary, e.g.:
//
//	2 vulnerable dependencies  🔴 1  🟠 1
//	⚠ 1 dependency could not be checked
func (s SecuritySummary) Render() string {
	if s.TotalVulnerable > 0 {
		var parts []string
		// Order: most severe first.
		for _, sev := range []security.Severity{
			security.SeverityCritical,
			security.SeverityHigh,
			security.SeverityMedium,
			security.SeverityLow,
			security.SeverityUnknown,
		} {
			if n := s.BySeverity[sev]; n > 0 {
				parts = append(parts, severityBadgeCompact(sev, n))
			}
		}
		line := fmt.Sprintf("%d vulnerable %s  %s", s.TotalVulnerable,
			pluralWord(s.TotalVulnerable, "dependency", "dependencies"),
			strings.Join(parts, "  "))
		out := line
		if s.FailedChecks > 0 {
			out += "\n" + warningStyle.Render(fmt.Sprintf("⚠ %d %s could not be checked",
				s.FailedChecks, pluralWord(s.FailedChecks, "dependency", "dependencies")))
		}
		return out
	}
	if s.FailedChecks > 0 {
		return warningStyle.Render(fmt.Sprintf("⚠ %d %s could not be checked",
			s.FailedChecks, pluralWord(s.FailedChecks, "dependency", "dependencies")))
	}
	return ""
}
