// Package outdated finds software that no longer gets fixes: WordPress
// releases with security fixes not installed, plugins closed on
// wordpress.org, plugins and themes abandoned by their authors, and PHP
// versions past their end of life.
package outdated

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// API reads release information from api.wordpress.org, caching it in a
// directory of the state (it changes slowly).
type API struct {
	BaseURL   string // https://api.wordpress.org
	HTTP      *http.Client
	UserAgent string
	CacheDir  string
	now       func() time.Time

	mu     sync.Mutex
	memory map[string][]byte
}

// cacheFor is how long answers are reused.
const cacheFor = 20 * time.Hour

var reSafe = regexp.MustCompile(`[^a-z0-9._-]`)

func (a *API) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// get returns the body of a GET (also of a 404, which explains why), from
// the cache when recent; found is false for an empty answer.
func (a *API) get(ctx context.Context, name, u string) ([]byte, bool, error) {
	a.mu.Lock()
	if a.memory == nil {
		a.memory = map[string][]byte{}
	}
	if b, ok := a.memory[name]; ok {
		a.mu.Unlock()
		return b, b != nil, nil
	}
	a.mu.Unlock()
	file := ""
	if a.CacheDir != "" {
		file = filepath.Join(a.CacheDir, reSafe.ReplaceAllString(strings.ToLower(name), "_")+".json")
		if info, err := os.Stat(file); err == nil && a.clock().Sub(info.ModTime()) < cacheFor {
			if b, err := os.ReadFile(file); err == nil {
				if len(b) == 0 {
					b = nil
				}
				a.remember(name, b)
				return b, b != nil, nil
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", a.UserAgent)
	client := a.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("api.wordpress.org: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return nil, false, fmt.Errorf("api.wordpress.org: HTTP %d", resp.StatusCode)
	}
	// A 404 has a body too: "Plugin not found." for premium plugins, and
	// the reason for closed ones.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, false, err
	}
	if len(body) == 0 {
		body = nil
	}
	if file != "" {
		os.MkdirAll(a.CacheDir, 0o700)
		os.WriteFile(file, body, 0o600)
	}
	a.remember(name, body)
	return body, body != nil, nil
}

func (a *API) remember(name string, b []byte) {
	a.mu.Lock()
	a.memory[name] = b
	a.mu.Unlock()
}

func (a *API) base() string {
	if a.BaseURL != "" {
		return strings.TrimSuffix(a.BaseURL, "/")
	}
	return "https://api.wordpress.org"
}

// CoreStatus is "latest", "outdated" (the last release of an older
// branch) or "insecure" (security fixes are available), with the latest
// release of the same branch; "" when wordpress.org does not know it.
func (a *API) CoreStatus(ctx context.Context, version string) (status, branchLatest string, err error) {
	body, found, err := a.get(ctx, "core-stable-check", a.base()+"/core/stable-check/1.0/")
	if err != nil || !found {
		return "", "", err
	}
	var all map[string]string
	if err := json.Unmarshal(body, &all); err != nil {
		return "", "", fmt.Errorf("api.wordpress.org stable-check: %w", err)
	}
	status = all[version]
	branch := branchOf(version)
	for v, s := range all {
		if branchOf(v) == branch && (s == "latest" || s == "outdated") {
			branchLatest = v
		}
	}
	return status, branchLatest, nil
}

func branchOf(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// Info is what wordpress.org says about a plugin or a theme.
type Info struct {
	Found       bool
	Version     string
	LastUpdated time.Time
	Closed      bool
	ClosedDate  string
	// Reason of a closure: "security-issue", "guideline-violation",
	// "author-request", "unknown"…
	Reason, ReasonText string
}

// reLastUpdated reads "2026-11-10 5:46am GMT" or "2026-11-10".
var reLastUpdated = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})`)

// PluginInfo returns what wordpress.org says about a plugin.
func (a *API) PluginInfo(ctx context.Context, slug string) (Info, error) {
	q := url.Values{"action": {"plugin_information"}, "request[slug]": {slug}}
	for _, f := range []string{"sections", "versions", "reviews", "screenshots", "banners", "ratings", "contributors", "description", "tags", "icons", "compatibility"} {
		q.Set("request[fields]["+f+"]", "0")
	}
	return a.info(ctx, "plugin-"+slug, a.base()+"/plugins/info/1.2/?"+q.Encode())
}

// ThemeInfo returns what wordpress.org says about a theme.
func (a *API) ThemeInfo(ctx context.Context, slug string) (Info, error) {
	q := url.Values{"action": {"theme_information"}, "request[slug]": {slug}, "request[fields][sections]": {"0"}}
	return a.info(ctx, "theme-"+slug, a.base()+"/themes/info/1.2/?"+q.Encode())
}

func (a *API) info(ctx context.Context, name, u string) (Info, error) {
	body, found, err := a.get(ctx, name, u)
	if err != nil || !found {
		return Info{}, err
	}
	var doc struct {
		Version     string `json:"version"`
		LastUpdated string `json:"last_updated"`
		Error       string `json:"error"`
		Closed      bool   `json:"closed"`
		ClosedDate  string `json:"closed_date"`
		Reason      string `json:"reason"`
		ReasonText  string `json:"reason_text"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Info{}, fmt.Errorf("api.wordpress.org %s: %w", name, err)
	}
	if doc.Closed {
		return Info{Found: true, Closed: true, ClosedDate: doc.ClosedDate, Reason: doc.Reason, ReasonText: doc.ReasonText}, nil
	}
	if doc.Error != "" || doc.Version == "" {
		return Info{}, nil // "Plugin not found.": premium or custom
	}
	info := Info{Found: true, Version: doc.Version}
	if m := reLastUpdated.FindStringSubmatch(doc.LastUpdated); m != nil {
		info.LastUpdated, _ = time.Parse("2006-01-02", m[1])
	}
	return info, nil
}
