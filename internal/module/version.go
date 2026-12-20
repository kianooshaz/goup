package module

import (
	"strconv"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// ClassifyUpdate determines the type of update between current and latest versions.
//
// It handles:
//   - Standard semantic versions (v1.2.3)
//   - v0.x versions (treated as unstable; any v0.x → v0.y update is UpdateMinor,
//     v0.x → v1.y is UpdateMajor)
//   - Pseudo-versions (v0.0.0-202…)
//   - Pre-release versions (v1.2.3-alpha)
//   - Major version suffixes (/v2, /v3, etc.)
//
// If the versions cannot be classified, UpdateUnknown is returned.
func ClassifyUpdate(current, latest string) UpdateType {
	if current == "" || latest == "" {
		return UpdateUnknown
	}

	// Ensure both have "v" prefix for semver package.
	cur := semver.Canonical(current)
	lat := semver.Canonical(latest)

	if cur == "" || lat == "" {
		// One or both are not valid semantic versions (e.g., pseudo-versions
		// without a base tag). Fall back to string comparison.
		return fallbackClassify(current, latest)
	}

	cmp := semver.Compare(cur, lat)
	if cmp >= 0 {
		// Current is already at or ahead of "latest" (shouldn't normally
		// happen in the update list, but be defensive).
		return UpdateUnknown
	}

	curMajor := semver.Major(cur)
	latMajor := semver.Major(lat)

	if curMajor != latMajor {
		return UpdateMajor
	}

	curMajorMinor := semver.MajorMinor(cur)
	latMajorMinor := semver.MajorMinor(lat)

	if curMajorMinor != latMajorMinor {
		return UpdateMinor
	}

	// Same major.minor — must be a patch update.
	// But check if current is a pre-release of the same version.
	curPre := semver.Prerelease(cur)
	latPre := semver.Prerelease(lat)

	if curPre != "" && latPre == "" {
		// Current is a pre-release of the stable version.
		return UpdatePatch
	}

	// Same major.minor.patch but current has a different pre-release? Unusual.
	return UpdatePatch
}

// fallbackClassify handles edge cases where semver.Canonical fails.
func fallbackClassify(current, latest string) UpdateType {
	// Pseudo-versions are not classified as patch/minor/major.
	if isPseudoVersion(current) || isPseudoVersion(latest) {
		return UpdateUnknown
	}

	// Try basic semver parsing manually.
	curMaj, curMin, curPat := parseVersionParts(current)
	latMaj, latMin, latPat := parseVersionParts(latest)

	if curMaj < 0 || latMaj < 0 {
		return UpdateUnknown
	}

	if curMaj != latMaj {
		return UpdateMajor
	}
	if curMin != latMin {
		return UpdateMinor
	}
	if curPat != latPat {
		return UpdatePatch
	}
	return UpdateUnknown
}

// isPseudoVersion reports whether v is a Go module pseudo-version,
// tolerating a missing "v" prefix.
func isPseudoVersion(v string) bool {
	if module.IsPseudoVersion(v) {
		return true
	}
	return !strings.HasPrefix(v, "v") && module.IsPseudoVersion("v"+v)
}

// parseVersionParts attempts to extract major, minor, patch from a version string.
// Returns -1 for any part that cannot be parsed.
func parseVersionParts(v string) (major, minor, patch int) {
	major, minor, patch = -1, -1, -1

	cleaned := strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")

	// Strip pre-release suffix (e.g., "-alpha" from "1.2.3-alpha").
	if idx := strings.IndexByte(cleaned, '-'); idx >= 0 {
		cleaned = cleaned[:idx]
	}

	// Strip build metadata.
	if idx := strings.IndexByte(cleaned, '+'); idx >= 0 {
		cleaned = cleaned[:idx]
	}

	parts := strings.SplitN(cleaned, ".", 3)
	major = parseVersionNumber(parts[0])
	if len(parts) < 2 {
		return
	}
	minor = parseVersionNumber(parts[1])
	if len(parts) < 3 {
		return
	}
	patch = parseVersionNumber(parts[2])
	return
}

// parseVersionNumber parses a non-negative integer component, returning -1
// on any non-digit input.
func parseVersionNumber(s string) int {
	if s == "" {
		return -1
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}
