package vulns

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
)

// Software is a piece of software installed on a site.
type Software struct {
	// Kind is "core", "plugin" or "theme".
	Kind, Slug, Name, Version string
	// Path is the plugin or theme directory (or main file), or the core.
	Path string
}

// headerBytes is how much of a file WordPress reads for its headers.
const headerBytes = 8 << 10

var headerRes = map[string]*regexp.Regexp{}

func init() {
	for _, n := range []string{"Plugin Name", "Theme Name", "Version"} {
		headerRes[n] = regexp.MustCompile(`(?mi)^[ \t/*#@]*` + regexp.QuoteMeta(n) + `:(.*)$`)
	}
}

// header reads a "Name: value" header the way get_file_data() does.
func header(data, name string) string {
	m := headerRes[name].FindStringSubmatch(data)
	if m == nil {
		return ""
	}
	v := strings.TrimSpace(m[1])
	v = strings.TrimSpace(strings.TrimSuffix(v, "*/"))
	return v
}

func readHead(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, headerBytes))
	return strings.ReplaceAll(string(b), "\r", "\n")
}

// singleFileSlugs maps plugins made of one file in the plugins directory
// to their wordpress.org slug.
var singleFileSlugs = map[string]string{"hello.php": "hello-dolly"}

// Inventory lists the core, the plugins and the themes of a site with their
// versions, read from the files. mu-plugins have no slug and are not
// listed. The error reports a plugins or themes directory that cannot be
// read.
func Inventory(site discovery.Site) ([]Software, error) {
	var out []Software
	if site.Version != "" {
		out = append(out, Software{Kind: "core", Slug: "wordpress", Name: "WordPress", Version: site.Version, Path: site.CoreDir})
	}
	if site.ContentDir == "" {
		return out, nil
	}
	plugins := filepath.Join(site.ContentDir, "plugins")
	entries, err := os.ReadDir(plugins)
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	for _, e := range entries {
		path := filepath.Join(plugins, e.Name())
		info, err := os.Stat(path) // follows links (plugins installed by Composer may be links)
		if err != nil {
			continue
		}
		switch {
		case info.IsDir():
			if sw, ok := pluginDir(path, e.Name()); ok {
				out = append(out, sw)
			}
		case strings.HasSuffix(e.Name(), ".php"):
			h := readHead(path)
			if name := header(h, "Plugin Name"); name != "" {
				slug := strings.TrimSuffix(e.Name(), ".php")
				if s, ok := singleFileSlugs[e.Name()]; ok {
					slug = s
				}
				out = append(out, Software{Kind: "plugin", Slug: slug, Name: name, Version: header(h, "Version"), Path: path})
			}
		}
	}
	themes := filepath.Join(site.ContentDir, "themes")
	entries, err = os.ReadDir(themes)
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	for _, e := range entries {
		dir := filepath.Join(themes, e.Name())
		h := readHead(filepath.Join(dir, "style.css"))
		if name := header(h, "Theme Name"); name != "" {
			out = append(out, Software{Kind: "theme", Slug: e.Name(), Name: name, Version: header(h, "Version"), Path: dir})
		}
	}
	return out, nil
}

// pluginDir finds the main file of a plugin: a PHP file directly in its
// directory with a "Plugin Name" header (WordPress looks there only).
func pluginDir(dir, slug string) (Software, bool) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return Software{}, false
	}
	// The file named after the directory is the usual main file: try it
	// first, then the others in order.
	sort.SliceStable(files, func(i, j int) bool { return files[i].Name() == slug+".php" && files[j].Name() != slug+".php" })
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".php") {
			continue
		}
		h := readHead(filepath.Join(dir, f.Name()))
		if name := header(h, "Plugin Name"); name != "" {
			return Software{Kind: "plugin", Slug: slug, Name: name, Version: header(h, "Version"), Path: dir}, true
		}
	}
	return Software{}, false
}
