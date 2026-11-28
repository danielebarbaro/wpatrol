// Package integrity checks the files of plugins and themes: against the
// official releases on wordpress.org when they are published there, and
// against a recorded reference otherwise (premium and custom code).
package integrity

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultBaseURL serves plugin checksums and theme packages.
const DefaultBaseURL = "https://downloads.wordpress.org"

// Sums maps a file path (relative to the plugin or theme directory, with
// forward slashes) to its accepted SHA-256 hashes: wordpress.org lists more
// than one when the tag and trunk differ.
type Sums map[string][]string

// notFoundFor is how long "not on wordpress.org" is remembered: a premium
// plugin stays premium, but a slug may be published later.
const notFoundFor = 7 * 24 * time.Hour

// maxThemeZip bounds the theme packages downloaded.
const maxThemeZip = 64 << 20

// reSlug and reVersion keep slugs and versions safe to use in URLs and
// cache file names.
var (
	reSlug    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	reVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)
)

// Official fetches the hashes of official releases, keeping them in a cache
// directory (they never change for a given version).
type Official struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	CacheDir  string
	now       func() time.Time
}

type cachedSums struct {
	Found   bool      `json:"found"`
	Fetched time.Time `json:"fetched"`
	Sums    Sums      `json:"sums,omitempty"`
}

// Get returns the hashes of a plugin or theme version. found is false when
// wordpress.org does not have it (premium, custom, or an unpublished
// version).
func (o *Official) Get(ctx context.Context, kind, slug, version string) (Sums, bool, error) {
	if !reSlug.MatchString(slug) || !reVersion.MatchString(version) {
		return nil, false, nil // not a wordpress.org slug or version
	}
	now := time.Now
	if o.now != nil {
		now = o.now
	}
	cacheFile := ""
	if o.CacheDir != "" {
		cacheFile = filepath.Join(o.CacheDir, kind+"-"+slug+"-"+version+".json")
		if data, err := os.ReadFile(cacheFile); err == nil {
			var c cachedSums
			if json.Unmarshal(data, &c) == nil && (c.Found || now().Sub(c.Fetched) < notFoundFor) {
				return c.Sums, c.Found, nil
			}
		}
	}
	var sums Sums
	var found bool
	var err error
	switch kind {
	case "plugin":
		sums, found, err = o.pluginSums(ctx, slug, version)
	case "theme":
		sums, found, err = o.themeSums(ctx, slug, version)
	default:
		return nil, false, fmt.Errorf("unknown kind %q", kind)
	}
	if err != nil {
		return nil, false, err
	}
	if cacheFile != "" {
		if data, err := json.Marshal(cachedSums{Found: found, Fetched: now(), Sums: sums}); err == nil {
			os.MkdirAll(o.CacheDir, 0o700)
			tmp := cacheFile + ".tmp"
			if os.WriteFile(tmp, data, 0o600) == nil {
				os.Rename(tmp, cacheFile)
			}
		}
	}
	return sums, found, nil
}

func (o *Official) base() string {
	if o.BaseURL != "" {
		return strings.TrimSuffix(o.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (o *Official) fetch(ctx context.Context, u string, limit int64) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", o.UserAgent)
	client := o.HTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("wordpress.org: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, nil
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("wordpress.org: HTTP %d for %s", resp.StatusCode, u)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, false, fmt.Errorf("wordpress.org: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, false, fmt.Errorf("wordpress.org: %s is larger than %d MB", u, limit>>20)
	}
	return data, true, nil
}

// hashes accepts a hash or a list of hashes.
type hashes []string

func (h *hashes) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*h = hashes{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*h = many
	return nil
}

func (o *Official) pluginSums(ctx context.Context, slug, version string) (Sums, bool, error) {
	u := o.base() + "/plugin-checksums/" + url.PathEscape(slug) + "/" + url.PathEscape(version) + ".json"
	data, found, err := o.fetch(ctx, u, 32<<20)
	if err != nil || !found {
		return nil, false, err
	}
	var doc struct {
		Files map[string]struct {
			SHA256 hashes `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false, fmt.Errorf("wordpress.org checksums of %s %s: %w", slug, version, err)
	}
	sums := Sums{}
	for p, f := range doc.Files {
		sums[p] = f.SHA256
	}
	return sums, len(sums) > 0, nil
}

// themeSums hashes the files of the theme package: wordpress.org publishes
// no checksums for themes.
func (o *Official) themeSums(ctx context.Context, slug, version string) (Sums, bool, error) {
	u := o.base() + "/theme/" + url.PathEscape(slug) + "." + url.PathEscape(version) + ".zip"
	data, found, err := o.fetch(ctx, u, maxThemeZip)
	if err != nil || !found {
		return nil, false, err
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false, fmt.Errorf("theme package %s %s: %w", slug, version, err)
	}
	sums := Sums{}
	prefix := slug + "/"
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasPrefix(f.Name, prefix) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, false, err
		}
		h := sha256.New()
		_, err = io.Copy(h, io.LimitReader(rc, maxThemeZip))
		rc.Close()
		if err != nil {
			return nil, false, err
		}
		sums[strings.TrimPrefix(f.Name, prefix)] = []string{hex.EncodeToString(h.Sum(nil))}
	}
	if len(sums) == 0 {
		return nil, false, errors.New("theme package " + slug + " " + version + " is empty")
	}
	return sums, true, nil
}
