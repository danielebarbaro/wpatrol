package discovery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultRoots are the directories searched when no root is configured.
var DefaultRoots = []string{"/home", "/var/www", "/srv"}

// DefaultMaxDepth limits how deep below a root the walk goes. RunCloud sites
// sit at depth 3 (/home/<user>/webapps/<app>) and Bedrock cores two levels
// below that, so 8 leaves plenty of room.
const DefaultMaxDepth = 8

// Options controls a discovery run.
type Options struct {
	Roots    []string // directories to search; DefaultRoots when empty
	Exclude  []string // path prefixes to skip
	MaxDepth int      // DefaultMaxDepth when <= 0
}

// skipNames are directory names that never contain a WordPress installation
// worth scanning and can be huge.
var skipNames = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"vendor":       true,
	"wp-admin":     true,
	"wp-includes":  true,
}

// Find walks the configured roots and returns the WordPress installations found.
func Find(opts Options) (Result, error) {
	roots := opts.Roots
	if len(roots) == 0 {
		roots = DefaultRoots
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	excludes, err := absAll(opts.Exclude)
	if err != nil {
		return Result{}, err
	}

	var res Result
	seen := map[string]bool{}

	for _, r := range roots {
		root, err := filepath.Abs(r)
		if err != nil {
			return Result{}, err
		}
		if _, err := os.Stat(root); err != nil {
			res.Skipped = append(res.Skipped, Skipped{Path: root, Reason: reason(err)})
			continue
		}

		walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				res.Skipped = append(res.Skipped, Skipped{Path: path, Reason: reason(err)})
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			// WalkDir does not follow symlinks: d.IsDir() is false for a link
			// to a directory, so linked trees are never scanned twice.
			if !d.IsDir() {
				return nil
			}
			if path != root {
				if skipNames[d.Name()] || isExcluded(path, excludes) || depth(root, path) > maxDepth {
					return fs.SkipDir
				}
			}
			// A content directory (plugins + themes) never contains a core, and
			// uploads can hold hundreds of thousands of files: skip it.
			if isContentDir(path) {
				return fs.SkipDir
			}
			if isCoreDir(path) && !seen[path] {
				seen[path] = true
				res.Sites = append(res.Sites, describe(path))
			}
			return nil
		})
		if walkErr != nil {
			return Result{}, walkErr
		}
	}

	res.Sites, res.Skipped = dropOldReleases(res.Sites, res.Skipped)
	sort.Slice(res.Sites, func(i, j int) bool { return res.Sites[i].WebRoot < res.Sites[j].WebRoot })
	return res, nil
}

func isCoreDir(dir string) bool {
	return fileExists(filepath.Join(dir, "wp-includes", "version.php")) &&
		fileExists(filepath.Join(dir, "wp-settings.php"))
}

func isContentDir(dir string) bool {
	return dirExists(filepath.Join(dir, "plugins")) && dirExists(filepath.Join(dir, "themes"))
}

func depth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return 0
	}
	return strings.Count(rel, string(filepath.Separator)) + 1
}

func isExcluded(path string, excludes []string) bool {
	for _, ex := range excludes {
		if path == ex || strings.HasPrefix(path, ex+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func absAll(paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		a, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func reason(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	default:
		return err.Error()
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// dropOldReleases keeps only the live release of sites deployed with tools
// such as Deployer or Capistrano (<app>/releases/<n>, with <app>/current
// pointing to the live one). Older releases are not served: they are
// reported as skipped instead of being scanned again.
func dropOldReleases(sites []Site, skipped []Skipped) ([]Site, []Skipped) {
	kept := sites[:0]
	for _, s := range sites {
		release, base, ok := releaseDir(s.WebRoot)
		if !ok {
			kept = append(kept, s)
			continue
		}
		live, err := filepath.EvalSymlinks(filepath.Join(base, "current"))
		if err != nil {
			kept = append(kept, s) // no "current" link: cannot tell, scan it
			continue
		}
		if real, err := filepath.EvalSymlinks(release); err == nil && real == live {
			kept = append(kept, s)
			continue
		}
		skipped = append(skipped, Skipped{Path: release, Reason: "old deployment release (current is " + filepath.Base(live) + ")"})
	}
	return kept, skipped
}

// releaseDir finds ".../releases/<name>" in path and returns that release
// directory and the application directory above "releases".
func releaseDir(path string) (release, base string, ok bool) {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i := len(parts) - 2; i > 0; i-- {
		if parts[i] == "releases" {
			base = strings.Join(parts[:i], "/")
			release = strings.Join(parts[:i+2], "/")
			return filepath.FromSlash(release), filepath.FromSlash(base), true
		}
	}
	return "", "", false
}
