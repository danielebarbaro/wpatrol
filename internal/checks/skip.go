package checks

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
)

// Exclusion is a check not run on a site because the configuration says
// so (skip).
type Exclusion struct {
	Check  string `json:"check"`
	Site   string `json:"site"`
	Reason string `json:"reason,omitempty"`
}

// Skips decides which checks are not run on which sites.
type Skips struct {
	rules []config.Skip
	used  map[[2]int]bool
}

// NewSkips returns the exclusions of the configuration.
func NewSkips(rules []config.Skip) *Skips {
	return &Skips{rules: rules, used: map[[2]int]bool{}}
}

// Skip tells whether check must not run on site, and why.
func (s *Skips) Skip(check string, site discovery.Site) (string, bool) {
	if s == nil {
		return "", false
	}
	for i, r := range s.rules {
		if r.Check != check {
			continue
		}
		for j, name := range r.Sites {
			if siteMatches(name, site) {
				s.used[[2]int{i, j}] = true
				return r.Reason, true
			}
		}
	}
	return "", false
}

// siteMatches compares a configured site with a site: its name, or a path
// that is its web root, its project root or a directory above them
// (Deployer releases change the web root at every deploy).
func siteMatches(name string, site discovery.Site) bool {
	if name == site.Name {
		return true
	}
	if !filepath.IsAbs(name) {
		return false
	}
	name = filepath.Clean(name)
	for _, p := range []string{site.WebRoot, site.ProjectRoot} {
		if p != "" && (p == name || strings.HasPrefix(p, name+string(filepath.Separator))) {
			return true
		}
	}
	return false
}

// Unused lists the configured sites that matched no site of the run, as
// "check: site": usually a typo or a site that is gone.
func (s *Skips) Unused() []string {
	if s == nil {
		return nil
	}
	var out []string
	for i, r := range s.rules {
		for j, name := range r.Sites {
			if !s.used[[2]int{i, j}] {
				out = append(out, r.Check+": "+name)
			}
		}
	}
	sort.Strings(out)
	return out
}
