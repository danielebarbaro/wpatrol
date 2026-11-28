package vulns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
)

// sampleFeed has the shape of the Wordfence Intelligence v3 production feed
// (fields not used by wpatrol trimmed).
const sampleFeed = `{
 "a1": {"id": "a1", "title": "Contact Form 7 <= 5.3.1 - Unrestricted File Upload",
  "software": [{"type": "plugin", "name": "Contact Form 7", "slug": "contact-form-7",
    "affected_versions": {"* - 5.3.1": {"from_version": "*", "from_inclusive": true, "to_version": "5.3.1", "to_inclusive": true}},
    "patched": true, "patched_versions": ["5.3.2"], "remediation": "Update to version 5.3.2, or a newer patched version"}],
  "informational": false, "description": "…", "references": ["https://example.org"],
  "cwe": {"id": 434, "name": "Unrestricted Upload", "description": "…"},
  "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8, "rating": "Critical"},
  "cve": "CVE-2020-35489", "cve_link": "https://www.cve.org/CVERecord?id=CVE-2020-35489", "researchers": [],
  "published": "2020-12-17 00:00:00", "updated": "2023-01-01 00:00:00", "copyrights": {}},
 "a2": {"id": "a2", "title": "Contact Form 7 < 5.8.4 - Stored XSS", "software": [{"type": "plugin", "name": "Contact Form 7", "slug": "contact-form-7",
    "affected_versions": {"* - 5.8.3": {"from_version": "*", "from_inclusive": true, "to_version": "5.8.4", "to_inclusive": false}},
    "patched": true, "patched_versions": ["5.8.4"], "remediation": "x"}], "references": [], "cvss": {"vector": "x", "score": 6.4, "rating": "Medium"},
    "cve": null, "cwe": null, "researchers": [], "description": "", "published": null, "updated": null, "copyrights": {}},
 "c1": {"id": "c1", "title": "WordPress Core 6.0 - 6.4.2 - PHP Object Injection", "software": [{"type": "core", "name": "WordPress", "slug": "wordpress",
    "affected_versions": {"6.0 - 6.0.6": {"from_version": "6.0", "from_inclusive": true, "to_version": "6.0.6", "to_inclusive": true},
                          "6.4 - 6.4.2": {"from_version": "6.4", "from_inclusive": true, "to_version": "6.4.2", "to_inclusive": true}},
    "patched": true, "patched_versions": ["6.0.7", "6.4.3"], "remediation": "x"}], "references": [], "cvss": {"vector": "x", "score": 7.2, "rating": "High"},
    "cve": "CVE-2024-0001", "cwe": null, "researchers": [], "description": "", "published": null, "updated": null, "copyrights": {}},
 "t1": {"id": "t1", "title": "Abandoned Theme - Remote Code Execution", "software": [{"type": "theme", "name": "Abandoned", "slug": "abandoned",
    "affected_versions": {"*": {"from_version": "*", "from_inclusive": true, "to_version": "*", "to_inclusive": true}},
    "patched": false, "patched_versions": [], "remediation": "No known patch"}], "references": [], "cvss": null,
    "cve": null, "cwe": null, "researchers": [], "description": "", "published": null, "updated": null, "copyrights": {}}
}`

func TestParseAndLookup(t *testing.T) {
	ix, err := Parse(strings.NewReader(sampleFeed))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		kind, slug, version string
		want                int
	}{
		{"plugin", "contact-form-7", "5.3.1", 2},
		{"plugin", "contact-form-7", "5.3.2", 1},
		{"plugin", "contact-form-7", "5.8.3", 1},
		{"plugin", "contact-form-7", "5.8.4", 0},
		{"core", "wordpress", "6.4.2", 1},
		{"core", "wordpress", "6.4.3", 0},
		{"core", "wordpress", "6.1", 0},   // between the two ranges
		{"core", "wordpress", "6.0.7", 0}, // fixed release of an older branch
		{"theme", "abandoned", "1.0", 1},
		{"plugin", "unknown", "1.0", 0},
	}
	for _, c := range cases {
		if got := ix.Lookup(c.kind, c.slug, c.version); len(got) != c.want {
			t.Errorf("%s %s %s: %d vulnerabilities, want %d", c.kind, c.slug, c.version, len(got), c.want)
		}
	}
	v := ix.Lookup("plugin", "contact-form-7", "5.3.1")[0]
	if v.CVE != "CVE-2020-35489" || v.Score != 9.8 || v.URL() != "https://www.wordfence.com/threat-intel/vulnerabilities/id/a1" {
		t.Errorf("vulnerability: %+v", v)
	}
	if _, err := Parse(strings.NewReader(`[1,2]`)); err == nil {
		t.Error("expected an error for a feed that is not an object")
	}
}

func TestSourceCacheAndErrors(t *testing.T) {
	var calls atomic.Int32
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer k3y" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1200")
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			w.Write([]byte(sampleFeed))
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 12, 5, 0, 0, 0, time.UTC)
	cache := filepath.Join(t.TempDir(), "vulnerabilities.gob")
	src := &Source{URL: srv.URL, APIKey: "k3y", CacheFile: cache, now: func() time.Time { return now }}
	load := func() error { _, err := src.Load(context.Background()); return err }

	// First run, while another server with the same key just downloaded:
	// 429, and no further request before the time asked (20 minutes).
	status = http.StatusTooManyRequests
	var rl *RateLimitError
	if err := load(); !errors.As(err, &rl) || calls.Load() != 1 || !strings.Contains(err.Error(), "one download of the vulnerability feed every 30 minutes") {
		t.Fatalf("429: %v, %d calls", err, calls.Load())
	}
	now = now.Add(10 * time.Minute)
	if err := load(); err == nil || calls.Load() != 1 {
		t.Errorf("before Retry-After: %v, %d calls (want no request)", err, calls.Load())
	}
	now = now.Add(11 * time.Minute)
	status = http.StatusOK
	if err := load(); err != nil || calls.Load() != 2 {
		t.Fatalf("after Retry-After: %v, %d calls", err, calls.Load())
	}
	if _, err := os.Stat(cache + ".retry"); err == nil {
		t.Error("the retry time should be cleared after a download")
	}
	// Within a day: the cache is used.
	now = now.Add(9 * time.Hour)
	if err := load(); err != nil || calls.Load() != 2 {
		t.Errorf("cached load: %v, %d calls", err, calls.Load())
	}
	// Older: downloaded again; when that fails, the copy still serves for a
	// week, also while waiting for Retry-After.
	now = now.Add(24 * time.Hour)
	status = http.StatusTooManyRequests
	if err := load(); err != nil || calls.Load() != 3 {
		t.Errorf("stale copy: %v, %d calls", err, calls.Load())
	}
	if err := load(); err != nil || calls.Load() != 3 {
		t.Errorf("stale copy while waiting: %v, %d calls", err, calls.Load())
	}
	now = now.Add(8 * 24 * time.Hour)
	if err := load(); !errors.As(err, &rl) {
		t.Errorf("too old a copy: %v", err)
	}
	// A wrong key is explained.
	bad := &Source{URL: srv.URL, APIKey: "wrong"}
	if _, err := bad.Load(context.Background()); err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := (&Source{URL: srv.URL}).Load(context.Background()); err != ErrNoKey {
		t.Errorf("no key: %v", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 12, 5, 0, 0, 0, time.UTC)
	for h, want := range map[string]time.Duration{
		"120":                           2 * time.Minute,
		"Thu, 12 Nov 2026 05:45:00 GMT": 45 * time.Minute,
		"":                              defaultWait,
		"soon":                          defaultWait,
	} {
		if got := parseRetryAfter(h, now); got != want {
			t.Errorf("%q: %s, want %s", h, got, want)
		}
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInventory(t *testing.T) {
	content := t.TempDir()
	p := func(rel string) string { return filepath.Join(content, filepath.FromSlash(rel)) }
	write(t, p("plugins/contact-form-7/includes/x.php"), "<?php")
	write(t, p("plugins/contact-form-7/wp-contact-form-7.php"), "<?php\n/*\nPlugin Name: Contact Form 7\nVersion: 5.3.1\n*/")
	write(t, p("plugins/contact-form-7/uninstall.php"), "<?php // no header")
	write(t, p("plugins/akismet/akismet.php"), "<?php\r\n/**\r\n * Plugin Name: Akismet Anti-spam\r\n * Version: 5.3 */\r\n")
	write(t, p("plugins/hello.php"), "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/")
	write(t, p("plugins/index.php"), "<?php // Silence is golden.")
	write(t, p("plugins/not-a-plugin/readme.txt"), "x")
	write(t, p("themes/twentytwentyfour/style.css"), "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.2\n*/")
	write(t, p("themes/broken/index.php"), "<?php")
	inv, err := Inventory(discovery.Site{CoreDir: "/srv/wp", ContentDir: content, Version: "6.4.2"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range inv {
		got[s.Kind+"/"+s.Slug] = s.Name + " " + s.Version
	}
	want := map[string]string{
		"core/wordpress":         "WordPress 6.4.2",
		"plugin/contact-form-7":  "Contact Form 7 5.3.1",
		"plugin/akismet":         "Akismet Anti-spam 5.3",
		"plugin/hello-dolly":     "Hello Dolly 1.7.2",
		"theme/twentytwentyfour": "Twenty Twenty-Four 1.2",
	}
	if len(got) != len(want) {
		t.Errorf("inventory: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestRefreshAndBackground(t *testing.T) {
	var calls atomic.Int32
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(status)
		if status == http.StatusOK {
			w.Write([]byte(sampleFeed))
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 12, 5, 7, 0, 0, time.UTC)
	cache := filepath.Join(t.TempDir(), "vulnerabilities.gob")
	src := &Source{URL: srv.URL, APIKey: "k", CacheFile: cache, now: func() time.Time { return now }}

	u, err := src.Refresh(context.Background(), false)
	if err != nil || u.Status != "downloaded" || u.Entries != 3 || !u.Usable {
		t.Fatalf("first refresh: %+v %v", u, err)
	}
	now = now.Add(time.Hour)
	if u, _ := src.Refresh(context.Background(), false); u.Status != "fresh" || calls.Load() != 1 {
		t.Errorf("an hour later: %+v, %d calls", u, calls.Load())
	}
	// A day later another server with the same key was quicker.
	now = now.Add(23 * time.Hour)
	status = http.StatusTooManyRequests
	if u, err := src.Refresh(context.Background(), false); err != nil || u.Status != "postponed" || !u.Usable {
		t.Errorf("429: %+v %v", u, err)
	}
	if u, _ := src.Refresh(context.Background(), true); u.Status != "postponed" || calls.Load() != 2 {
		t.Errorf("even --force waits for Retry-After: %+v, %d calls", u, calls.Load())
	}
	// A network failure with a usable copy is reported, the copy kept.
	now = now.Add(time.Hour)
	status = http.StatusBadGateway
	if u, err := src.Refresh(context.Background(), false); err == nil || !u.Usable {
		t.Errorf("502: %+v %v", u, err)
	}

	// Scans with the job installed use the day-old copy without downloading.
	scan := &Source{URL: srv.URL, APIKey: "k", CacheFile: cache, Background: true, now: func() time.Time { return now }}
	before := calls.Load()
	if ix, err := scan.Load(context.Background()); err != nil || ix == nil || calls.Load() != before {
		t.Errorf("background scan: %v, %d calls", err, calls.Load()-before)
	}
	// Without a copy at all, a scan still tries.
	scan.CacheFile = filepath.Join(t.TempDir(), "none.gob")
	status = http.StatusOK
	if _, err := scan.Load(context.Background()); err != nil || calls.Load() != before+1 {
		t.Errorf("first scan without a copy: %v", err)
	}
}
