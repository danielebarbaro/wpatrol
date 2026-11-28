package checks

import (
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// NormalizeIgnore turns the configured ignore patterns into absolute glob
// patterns: a pattern that does not start with "/" matches at any depth
// ("wp-content/uploads/cache/**" becomes "**/wp-content/uploads/cache/**").
func NormalizeIgnore(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = filepath.ToSlash(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "**/") {
			p = "**/" + p
		}
		out = append(out, p)
	}
	return out
}

// ValidIgnorePattern reports whether a pattern is a valid glob.
func ValidIgnorePattern(p string) bool {
	return doublestar.ValidatePattern(filepath.ToSlash(p))
}

// Ignore removes the findings whose path matches one of the patterns and
// counts them in rep.Ignored. Patterns must be normalized.
func Ignore(rep *Report, patterns []string) {
	if len(patterns) == 0 {
		return
	}
	kept := rep.Findings[:0]
	for _, f := range rep.Findings {
		if f.Path != "" && matchAny(patterns, filepath.ToSlash(f.Path)) {
			rep.Ignored++
			continue
		}
		kept = append(kept, f)
	}
	rep.Findings = kept
}

func matchAny(patterns []string, path string) bool {
	for _, p := range patterns {
		if ok, _ := doublestar.Match(p, path); ok {
			return true
		}
	}
	return false
}
