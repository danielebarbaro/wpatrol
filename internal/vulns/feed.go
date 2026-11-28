// Package vulns finds the core, plugin and theme versions installed on a
// site that have known vulnerabilities, using the Wordfence Intelligence
// vulnerability feed.
package vulns

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/phpver"
)

// downloadTimeout allows for the size of the feed (over 120 MB) on slow
// connections.
const downloadTimeout = 10 * time.Minute

// DefaultFeedURL is the Wordfence Intelligence feed with CVSS scores and
// remediation (v3 needs a free API key).
const DefaultFeedURL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"

const (
	// refreshAfter: the feed is downloaded again when the cached copy is
	// older (at most once a day with the default schedule).
	refreshAfter = 20 * time.Hour
	// maxStale: an older copy is used when the download fails, up to this
	// age; beyond it the check reports that it could not run.
	maxStale = 7 * 24 * time.Hour
	// cacheVersion changes with the format of the cache file.
	cacheVersion = 1
)

// Range is a range of affected versions; "*" means unbounded.
type Range struct {
	From, To                   string
	FromInclusive, ToInclusive bool
}

// Includes reports whether version is in the range.
func (r Range) Includes(version string) bool {
	if r.From != "*" {
		c := phpver.Compare(r.From, version)
		if c > 0 || (c == 0 && !r.FromInclusive) {
			return false
		}
	}
	if r.To != "*" {
		c := phpver.Compare(r.To, version)
		if c < 0 || (c == 0 && !r.ToInclusive) {
			return false
		}
	}
	return true
}

// Vuln is a vulnerability affecting one piece of software.
type Vuln struct {
	ID, Title, CVE string
	// Score is the CVSS base score (0 when the feed has none).
	Score         float64
	Informational bool
	Ranges        []Range
	// Patched lists the versions that fix it (empty: no fix yet).
	Patched []string
}

// Affects reports whether version is vulnerable.
func (v Vuln) Affects(version string) bool {
	for _, p := range v.Patched {
		if phpver.Compare(p, version) == 0 {
			return false // a fixed release inside the range (backport)
		}
	}
	for _, r := range v.Ranges {
		if r.Includes(version) {
			return true
		}
	}
	return false
}

// URL is the page of the vulnerability on wordfence.com.
func (v Vuln) URL() string {
	return "https://www.wordfence.com/threat-intel/vulnerabilities/id/" + v.ID
}

// Index maps "type/slug" (core/wordpress, plugin/<slug>, theme/<slug>) to
// the vulnerabilities of that software.
type Index struct {
	Version int
	Fetched time.Time
	Entries map[string][]Vuln
}

// Lookup returns the vulnerabilities affecting a version of a piece of
// software.
func (ix *Index) Lookup(kind, slug, version string) []Vuln {
	var out []Vuln
	for _, v := range ix.Entries[kind+"/"+slug] {
		if v.Affects(version) {
			out = append(out, v)
		}
	}
	return out
}

// feedRecord is the part of a feed record that is used.
type feedRecord struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Informational bool   `json:"informational"`
	CVE           string `json:"cve"`
	CVSS          *struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
	Software []struct {
		Type             string `json:"type"`
		Slug             string `json:"slug"`
		AffectedVersions map[string]struct {
			From          string `json:"from_version"`
			FromInclusive bool   `json:"from_inclusive"`
			To            string `json:"to_version"`
			ToInclusive   bool   `json:"to_inclusive"`
		} `json:"affected_versions"`
		PatchedVersions []string `json:"patched_versions"`
	} `json:"software"`
}

// Parse reads a feed: a JSON object of records, read one record at a time
// so that the whole document is never held in memory.
func Parse(r io.Reader) (*Index, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("vulnerability feed: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("vulnerability feed: not a JSON object")
	}
	ix := &Index{Version: cacheVersion, Entries: map[string][]Vuln{}}
	for dec.More() {
		if _, err := dec.Token(); err != nil { // the record's key
			return nil, fmt.Errorf("vulnerability feed: %w", err)
		}
		var rec feedRecord
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("vulnerability feed: %w", err)
		}
		for _, sw := range rec.Software {
			if sw.Slug == "" || (sw.Type != "core" && sw.Type != "plugin" && sw.Type != "theme") {
				continue
			}
			v := Vuln{ID: rec.ID, Title: rec.Title, CVE: rec.CVE, Informational: rec.Informational, Patched: sw.PatchedVersions}
			if rec.CVSS != nil {
				v.Score = rec.CVSS.Score
			}
			for _, a := range sw.AffectedVersions {
				v.Ranges = append(v.Ranges, Range{From: a.From, To: a.To, FromInclusive: a.FromInclusive, ToInclusive: a.ToInclusive})
			}
			key := sw.Type + "/" + sw.Slug
			ix.Entries[key] = append(ix.Entries[key], v)
		}
	}
	return ix, nil
}

// Source downloads the feed and keeps it in a cache file.
type Source struct {
	URL, APIKey string
	HTTP        *http.Client
	UserAgent   string
	// CacheFile keeps the parsed feed between runs ("" = none).
	CacheFile string
	// Background is set when the hourly refresh job is installed: scans
	// then use the copy they have (up to a week old) and leave downloads to
	// the job, which runs at a different minute on each server.
	Background bool
	now        func() time.Time
}

func (s *Source) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// RateLimitError reports that the API refused a download because of its
// limit: one download every 30 minutes per API key.
type RateLimitError struct {
	Until time.Time
	wait  time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("Wordfence allows one download of the vulnerability feed every 30 minutes per API key: next attempt after %s "+
		"(the same key on servers that scan at the same time? give each server its own key, or scan at times at least 30 minutes apart)",
		e.Until.Local().Format("15:04"))
}

// defaultWait is assumed when a 429 response has no Retry-After.
const defaultWait = 30 * time.Minute

// ErrNoKey is returned when no API key is configured.
var ErrNoKey = errors.New("no Wordfence Intelligence API key configured")

// Load returns the index: the cached copy when it is recent, otherwise a
// fresh download (or, if that fails, a cached copy up to a week old).
func (s *Source) Load(ctx context.Context) (*Index, error) {
	now := s.clock
	cached, _ := readCache(s.CacheFile)
	if cached != nil && now().Sub(cached.Fetched) < refreshAfter {
		return cached, nil
	}
	if s.Background && cached != nil && now().Sub(cached.Fetched) < maxStale {
		return cached, nil
	}
	stale := func(err error) (*Index, error) {
		if cached != nil && now().Sub(cached.Fetched) < maxStale {
			return cached, nil
		}
		return nil, err
	}
	// After a 429, no request before the time the API asked for: every
	// refused request would only delay the next one.
	if until := s.retryAfter(); now().Before(until) {
		return stale(&RateLimitError{Until: until})
	}
	ix, err := s.download(ctx)
	if err != nil {
		var rl *RateLimitError
		if errors.As(err, &rl) {
			rl.Until = now().Add(rl.wait)
			s.setRetryAfter(rl.Until)
		}
		return stale(err)
	}
	ix.Fetched = now()
	writeCache(s.CacheFile, ix) // failure only means downloading next time
	s.setRetryAfter(time.Time{})
	return ix, nil
}

// Update is the outcome of a refresh.
type Update struct {
	// Status is "fresh" (the copy is recent), "downloaded" or "postponed"
	// (waiting for the time Wordfence asked for).
	Status  string
	Fetched time.Time // when the copy in use was downloaded
	Until   time.Time // postponed: the next attempt
	Entries int       // software with known vulnerabilities in the copy
	// Usable tells whether a copy recent enough for scans is available.
	Usable bool
}

// Refresh downloads the feed when the copy is a day old (always with
// force), unless Wordfence asked to wait. It is what the hourly job runs.
func (s *Source) Refresh(ctx context.Context, force bool) (Update, error) {
	now := s.clock()
	cached, _ := readCache(s.CacheFile)
	u := Update{}
	if cached != nil {
		u.Fetched, u.Entries = cached.Fetched, len(cached.Entries)
		u.Usable = now.Sub(cached.Fetched) < maxStale
	}
	if cached != nil && !force && now.Sub(cached.Fetched) < refreshAfter {
		u.Status = "fresh"
		return u, nil
	}
	if until := s.retryAfter(); now.Before(until) {
		u.Status, u.Until = "postponed", until
		return u, nil
	}
	ix, err := s.download(ctx)
	if err != nil {
		var rl *RateLimitError
		if errors.As(err, &rl) {
			u.Status, u.Until = "postponed", now.Add(rl.wait)
			s.setRetryAfter(u.Until)
			return u, nil
		}
		return u, err
	}
	ix.Fetched = now
	if err := writeCache(s.CacheFile, ix); err != nil {
		return u, fmt.Errorf("cannot save the vulnerability feed: %w", err)
	}
	s.setRetryAfter(time.Time{})
	return Update{Status: "downloaded", Fetched: now, Entries: len(ix.Entries), Usable: true}, nil
}

func (s *Source) retryFile() string {
	if s.CacheFile == "" {
		return ""
	}
	return s.CacheFile + ".retry"
}

func (s *Source) retryAfter() time.Time {
	data, err := os.ReadFile(s.retryFile())
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	return t
}

func (s *Source) setRetryAfter(t time.Time) {
	f := s.retryFile()
	if f == "" {
		return
	}
	if t.IsZero() {
		os.Remove(f)
		return
	}
	os.MkdirAll(filepath.Dir(f), 0o700)
	os.WriteFile(f, []byte(t.UTC().Format(time.RFC3339)), 0o600)
}

// parseRetryAfter reads a Retry-After header: seconds or an HTTP date.
func parseRetryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if secs, err := strconv.Atoi(h); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return defaultWait
}

func (s *Source) download(ctx context.Context) (*Index, error) {
	if s.APIKey == "" {
		return nil, ErrNoKey
	}
	url := s.URL
	if url == "" {
		url = DefaultFeedURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.APIKey)
	req.Header.Set("User-Agent", s.UserAgent)
	client := s.HTTP
	if client == nil {
		client = &http.Client{Timeout: downloadTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot download the vulnerability feed: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("the Wordfence Intelligence API refused the API key (HTTP %d)", resp.StatusCode)
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, &RateLimitError{wait: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("vulnerability feed: HTTP %d from %s", resp.StatusCode, url)
	}
	return Parse(resp.Body)
}

func readCache(path string) (*Index, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ix Index
	if err := gob.NewDecoder(f).Decode(&ix); err != nil || ix.Version != cacheVersion {
		return nil, errors.New("unusable cache")
	}
	return &ix, nil
}

func writeCache(path string, ix *Index) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vulns-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := gob.NewEncoder(tmp).Encode(ix); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
