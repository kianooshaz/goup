package tui

import (
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// Search state lives entirely in the TUI layer: query is the current
// search text, searching is true while the input has focus. Filtering
// operates on the in-memory item list only — no discovery, network, or
// vulnerability-database activity happens per keystroke.

// enterSearch activates search mode, showing the input line.
func (m *Model) enterSearch() {
	m.searching = true
}

// handleSearchKey processes keyboard input while the search input has
// focus. Printable characters (including q, a, n) are inserted into the
// query; only navigation, selection, and the exit keys keep special
// meaning. Global shortcuts resume when search mode exits.
func (m *Model) handleSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case keyCtrlC:
		return m, tea.Quit

	case keyEsc:
		// Clear the query and exit search mode, restoring the full list.
		m.searching = false
		m.setQuery("")
		return m, nil

	case keyEnter:
		// Exit search mode, keeping the applied filter.
		m.searching = false
		return m, nil

	case keyBackspace, keyCtrlH:
		if r := []rune(m.query); len(r) > 0 {
			// Keep the cursor where it is when removing a character:
			// backspace widens the match set and should not jump the user
			// back to the top; rebuildVisible clamps it if needed.
			m.query = string(r[:len(r)-1])
			m.rebuildVisible()
		}

	case keyUp:
		if m.cursor > 0 {
			m.cursor--
			m.ensureCursorVisible()
		}

	case keyDown:
		if m.cursor < len(m.visible)-1 {
			m.cursor++
			m.ensureCursorVisible()
		}

	case keySpace:
		// Selection stays available while searching so the user can act
		// on filtered results directly.
		m.toggleSelection(m.cursor)

	default:
		if runes := msg.Runes; len(runes) > 0 {
			m.setQuery(m.query + string(runes))
		}
	}
	return m, nil
}

// setQuery replaces the search query and rebuilds the visible list. It also
// returns the view to the top: a new filter reorders and shortens the list,
// so a scroll offset left over from the previous (longer) list would hide
// the best matches above the fold — scrolling to the bottom and then
// searching used to show only the last few rows of the result.
func (m *Model) setQuery(q string) {
	m.query = q
	m.cursor = 0
	m.topIndex = 0
	m.rebuildVisible()
}

// applySearchFilter appends to dst the indices of items whose module path
// contains query (case-insensitive substring). An empty query matches
// everything.
func (m *Model) applySearchFilter(dst []int, query string) []int {
	if query == "" {
		for i := range m.items {
			dst = append(dst, i)
		}
		return dst
	}
	q := strings.ToLower(query)
	for i := range m.items {
		if strings.Contains(strings.ToLower(m.items[i].Dependency.Path), q) {
			dst = append(dst, i)
		}
	}
	return dst
}

// rankBySearch applies the earlier-match-first ordering to the filtered
// list. Stable, so equal-rank rows keep their prior order. Paths are
// lowercased once up front rather than on every sort comparison.
func (m *Model) rankBySearch(query string) {
	if query == "" {
		return
	}
	q := strings.ToLower(query)
	ranks := make(map[int]int, len(m.visible))
	for _, idx := range m.visible {
		path := strings.ToLower(m.items[idx].Dependency.Path)
		if pos := strings.Index(path, q); pos >= 0 {
			ranks[idx] = pos
		} else {
			ranks[idx] = int(^uint(0) >> 1)
		}
	}
	sort.SliceStable(m.visible, func(a, b int) bool {
		return ranks[m.visible[a]] < ranks[m.visible[b]]
	})
}

// searchActive reports whether a search filter is applied (input focused
// or a query is in effect).
func (m *Model) searchActive() bool {
	return m.searching || m.query != ""
}
