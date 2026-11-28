package outdated

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
)

// phpEOL is when each PHP branch stops receiving security fixes
// (https://www.php.net/supported-versions.php). Branches before 7.4 are
// long past it.
var phpEOL = map[string]string{
	"7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31",
	"8.3": "2027-12-31", "8.4": "2028-12-31", "8.5": "2029-12-31",
}

// PHPEnd returns when a PHP branch ("8.1") stops receiving security fixes;
// ok is false for branches this table does not know (newer ones).
func PHPEnd(branch string) (time.Time, bool) {
	if d, ok := phpEOL[branch]; ok {
		t, _ := time.Parse("2006-01-02", d)
		return t, true
	}
	if major, minor, ok := strings.Cut(branch, "."); ok && (major < "7" || (major == "7" && minor < "4")) && len(major) == 1 {
		return time.Date(2021, 12, 6, 0, 0, 0, 0, time.UTC), true // 7.3 and older
	}
	return time.Time{}, false
}

// Pool is a PHP-FPM pool: the version of PHP that runs it and what tells
// which site it serves.
type Pool struct {
	File, Name, Version, User string
	// Paths are the directories it mentions (chdir, open_basedir, …).
	Paths []string
}

// poolGlobs are where PHP-FPM pools are configured, with how to read the
// PHP version from the path: Debian/Ubuntu, RunCloud, Plesk, Remi.
var poolGlobs = []struct {
	glob string
	re   *regexp.Regexp
}{
	{"/etc/php/*/fpm/pool.d/*.conf", regexp.MustCompile(`^/etc/php/(\d+\.\d+)/`)},
	{"/etc/php*rc/fpm.d/*.conf", regexp.MustCompile(`^/etc/php(\d)(\d+)rc/`)},
	{"/opt/plesk/php/*/etc/php-fpm.d/*.conf", regexp.MustCompile(`^/opt/plesk/php/(\d+\.\d+)/`)},
	{"/etc/opt/remi/php*/php-fpm.d/*.conf", regexp.MustCompile(`^/etc/opt/remi/php(\d)(\d+)/`)},
}

var rePoolPath = regexp.MustCompile(`(/[^\s:;'"]+)`)

// Pools reads the PHP-FPM pools of the server (root prefixes the paths in
// tests). Unreadable files are skipped: without root they usually are.
func Pools(root string) []Pool {
	var out []Pool
	for _, g := range poolGlobs {
		files, _ := filepath.Glob(filepath.Join(root, g.glob))
		for _, f := range files {
			rel := "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(f, root)), "/")
			m := g.re.FindStringSubmatch(rel)
			if m == nil {
				continue
			}
			version := m[1]
			if len(m) == 3 {
				version = m[1] + "." + m[2]
			}
			p := Pool{File: f, Name: strings.TrimSuffix(filepath.Base(f), ".conf"), Version: version}
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(fh)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || line[0] == ';' || line[0] == '#' {
					continue
				}
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
				switch {
				case k == "user":
					p.User = v
				case k == "chdir" || strings.Contains(k, "open_basedir") || strings.Contains(k, "doc_root") || strings.Contains(k, "include_path"):
					for _, path := range rePoolPath.FindAllString(v, -1) {
						p.Paths = append(p.Paths, filepath.Clean(path))
					}
				}
			}
			fh.Close()
			out = append(out, p)
		}
	}
	return out
}

// SitePHP returns the PHP versions serving a site: the pool named after
// it (RunCloud names pools after the web application, Plesk after the
// domain), else the pools whose paths contain it, else the only pool of
// its system user. Empty when it cannot be told.
func SitePHP(pools []Pool, site discovery.Site) []string {
	pick := func(match func(Pool) bool) []string {
		seen := map[string]bool{}
		var out []string
		for _, p := range pools {
			if match(p) && !seen[p.Version] {
				seen[p.Version] = true
				out = append(out, p.Version)
			}
		}
		sort.Strings(out)
		return out
	}
	if v := pick(func(p Pool) bool { return site.Name != "" && p.Name == site.Name }); len(v) > 0 {
		return v
	}
	roots := []string{site.WebRoot, site.ProjectRoot}
	if v := pick(func(p Pool) bool {
		for _, path := range p.Paths {
			for _, r := range roots {
				if r != "" && path != "/" && (r == path || strings.HasPrefix(r, path+"/") || strings.HasPrefix(path, r+"/")) {
					return true
				}
			}
		}
		return false
	}); len(v) > 0 {
		return v
	}
	n := 0
	for _, p := range pools {
		if site.Owner != "" && p.User == site.Owner {
			n++
		}
	}
	if n == 1 {
		return pick(func(p Pool) bool { return p.User == site.Owner })
	}
	return nil
}
