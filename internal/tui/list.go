package tui

import (
	"sort"

	"github.com/kianooshaz/goup/internal/security"
)

// rebuildVisible recomputes which item indices the list shows, applying
// the filter pipeline in order:
//
//	all items → security-only filter → search filter →
//	security-urgency sort → search match-position rank
//
// Every stage is stable, so the discovery order survives where no stage
// has an opinion. The cursor is clamped to the new range.
func (m *Model) rebuildVisible() {
	m.visible = m.visible[:0]
	securityAvailable := m.hasSecurityData()
	if m.secMode == SecurityOnly && securityAvailable {
		for i := range m.items {
			if !m.items[i].Status.CheckedOK() || len(m.items[i].Status.Vulnerabilities) == 0 {
				continue
			}
			m.visible = append(m.visible, i)
		}
	} else {
		m.visible = m.applySearchFilter(m.visible, m.query)
	}

	if m.secMode == SecurityOnly && securityAvailable && m.query != "" {
		filtered := m.applySearchFilter(nil, m.query)
		// Keep only the search matches within the security-only list,
		// preserving that list's severity ordering.
		keep := make(map[int]bool, len(filtered))
		for _, i := range filtered {
			keep[i] = true
		}
		out := m.visible[:0]
		for _, i := range m.visible {
			if keep[i] {
				out = append(out, i)
			}
		}
		m.visible = out
	}

	// Security-urgency sorting needs security data; it is absent when the
	// pipeline skipped the check, so sort only when it exists.
	if securityAvailable {
		sort.SliceStable(m.visible, func(a, b int) bool {
			return secUrgency(m.items[m.visible[a]]) > secUrgency(m.items[m.visible[b]])
		})
	}
	m.rankBySearch(m.query)

	if m.cursor >= len(m.visible) {
		m.cursor = max(len(m.visible)-1, 0)
	}
	if m.topIndex > m.cursor {
		m.topIndex = m.cursor
	}
	// Guard against an offset past the end of a now-shorter list: the render
	// loop starts at topIndex, so an out-of-range offset would draw no rows
	// at all despite there being matches.
	if m.topIndex >= len(m.visible) {
		m.topIndex = max(len(m.visible)-1, 0)
	}
}

// secUrgency ranks a dependency for list ordering: vulnerable deps by
// severity, failed checks above clean deps, clean deps last.
func secUrgency(item security.DependencyStatus) int {
	switch {
	case item.Status.CheckedOK() && len(item.Status.Vulnerabilities) > 0:
		return 10 + item.Status.Severity.Rank()
	case !item.Status.CheckedOK():
		return 5
	default:
		return 0
	}
}

// hasSecurityData reports whether per-dependency security statuses are
// present. It is false when the check was disabled (--no-security or a
// disabled pipeline result) or before the result has arrived.
func (m *Model) hasSecurityData() bool {
	return m.secMode != SecurityOff && len(m.items) > 0
}

// securityFor returns the full security view of an item index, or a zero
// value when the index is out of range.
func (m *Model) securityFor(i int) security.DependencyStatus {
	if i < 0 || i >= len(m.items) {
		return security.DependencyStatus{}
	}
	return m.items[i]
}

// isSelected reports whether the item at index i is selected.
func (m *Model) isSelected(i int) bool {
	if i < 0 || i >= len(m.items) {
		return false
	}
	return m.selected[m.items[i].Dependency.Path]
}

// toggleSelection toggles the selection state of the visible row at index i.
func (m *Model) toggleSelection(i int) {
	if i < 0 || i >= len(m.visible) {
		return
	}
	path := m.items[m.visible[i]].Dependency.Path
	if m.selected[path] {
		delete(m.selected, path)
	} else {
		m.selected[path] = true
	}
}

// selectAll selects all currently displayed dependencies.
func (m *Model) selectAll() {
	for _, depIdx := range m.visible {
		m.selected[m.items[depIdx].Dependency.Path] = true
	}
}

// selectNone deselects all dependencies.
func (m *Model) selectNone() {
	m.selected = make(map[string]bool)
}

// pruneSelection removes selection entries whose module is no longer in the
// item list, keeping the selection map consistent across result refreshes.
func (m *Model) pruneSelection() {
	if len(m.selected) == 0 {
		return
	}
	present := make(map[string]bool, len(m.items))
	for _, it := range m.items {
		present[it.Dependency.Path] = true
	}
	for path := range m.selected {
		if !present[path] {
			delete(m.selected, path)
		}
	}
}

// selectedIndices returns the indices of all selected items in order.
func (m *Model) selectedIndices() []int {
	var indices []int
	for i := range m.items {
		if m.selected[m.items[i].Dependency.Path] {
			indices = append(indices, i)
		}
	}
	return indices
}

// listHeight returns how many dependency rows fit in the list viewport for
// the current terminal height.
func (m *Model) listHeight() int {
	visibleHeight := m.height - listChromeHeight
	if visibleHeight <= 0 {
		return minListHeight
	}
	return visibleHeight
}

// ensureCursorVisible adjusts topIndex so the cursor is visible.
func (m *Model) ensureCursorVisible() {
	visibleHeight := m.listHeight()
	if visibleHeight <= 0 {
		return
	}
	if m.cursor < m.topIndex {
		m.topIndex = m.cursor
	}
	if m.cursor >= m.topIndex+visibleHeight {
		m.topIndex = m.cursor - visibleHeight + 1
	}
}
