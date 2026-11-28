package dbscan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// Item is injected code found in a row.
type Item struct {
	// Where names the row: "option widget_custom_html", "post 42 “Home”".
	Where string
	Injection
}

// likeFilters keep the database from returning rows that cannot match:
// only those mentioning one of these are read and checked here.
var likeFilters = []string{"%eval%", "%assert%", "%base64\\_decode%", "%fromcharcode%", "%<iframe%",
	"%<script%", "%\\_0x%", "%document.write%", "%location%"}

func likeClause(column string) (string, []any) {
	parts := make([]string, len(likeFilters))
	args := make([]any, len(likeFilters))
	for i, f := range likeFilters {
		parts[i] = column + " LIKE ?"
		args[i] = f
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// maxPostRows bounds the posts read on one site.
const maxPostRows = 5000

// ScanContent looks for injected code in the options (transients, caches of
// remote content, are left out), the posts and the page builder data of
// every blog.
func ScanContent(ctx context.Context, db *sql.DB, blogs []admins.Blog, multisite bool, phpSig func([]byte) string) ([]Item, error) {
	var out []Item
	for _, b := range blogs {
		suffix := ""
		if multisite {
			suffix = fmt.Sprintf(" of site %d (%s)", b.ID, b.Name)
		}
		cond, args := likeClause("option_value")
		rows, err := db.QueryContext(ctx, "SELECT option_name, option_value FROM `"+b.Prefix+"options`"+
			" WHERE option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%' AND "+cond, args...)
		if isMissingTable(err) {
			continue // a site of the network without tables
		}
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var name string
			var val sql.NullString
			if err := rows.Scan(&name, &val); err != nil {
				rows.Close()
				return out, err
			}
			if inj, ok := Scan(val.String, phpSig); ok {
				out = append(out, Item{Where: "option " + name + suffix, Injection: inj})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}

		cond, args = likeClause("post_content")
		rows, err = db.QueryContext(ctx, "SELECT ID, post_type, post_title, post_content FROM `"+b.Prefix+"posts`"+
			" WHERE post_status NOT IN ('trash', 'auto-draft') AND post_type <> 'revision' AND "+cond+
			" ORDER BY ID LIMIT "+strconv.Itoa(maxPostRows), args...)
		if isMissingTable(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var id int64
			var typ, title string
			var content sql.NullString
			if err := rows.Scan(&id, &typ, &title, &content); err != nil {
				rows.Close()
				return out, err
			}
			if inj, ok := Scan(content.String, phpSig); ok {
				out = append(out, Item{Where: fmt.Sprintf("%s %d “%s”%s", typ, id, shorten(title, 60), suffix), Injection: inj})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}

		items, err := scanBuilderMeta(ctx, db, b, suffix, phpSig)
		out = append(out, items...)
		if err != nil {
			return out, fmt.Errorf("page builder data: %w", err)
		}
	}
	return out, nil
}

func shorten(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// SiteURLs reads siteurl and home of every blog, keyed "1/siteurl".
func SiteURLs(ctx context.Context, db *sql.DB, blogs []admins.Blog) (map[string]string, error) {
	out := map[string]string{}
	for _, b := range blogs {
		rows, err := db.QueryContext(ctx, "SELECT option_name, option_value FROM `"+b.Prefix+"options` WHERE option_name IN ('siteurl', 'home')")
		if isMissingTable(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name, val string
			if err := rows.Scan(&name, &val); err != nil {
				rows.Close()
				return nil, err
			}
			out[strconv.FormatInt(b.ID, 10)+"/"+name] = strings.TrimRight(val, "/")
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ActivePlugins lists the active_plugins entries of every blog and, for a
// network, the plugins active on all sites.
func ActivePlugins(ctx context.Context, db *sql.DB, c wpdb.Credentials, blogs []admins.Blog, multisite bool) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(val string, keys bool) {
		v, err := wpdb.Unserialize(val)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return
		}
		for k, x := range m {
			entry := k // active_sitewide_plugins: plugin => time
			if !keys {
				entry, _ = x.(string)
			}
			if entry != "" && !seen[entry] {
				seen[entry] = true
				out = append(out, entry)
			}
		}
	}
	for _, b := range blogs {
		var val string
		err := db.QueryRowContext(ctx, "SELECT option_value FROM `"+b.Prefix+"options` WHERE option_name = 'active_plugins'").Scan(&val)
		if errors.Is(err, sql.ErrNoRows) || isMissingTable(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		add(val, false)
	}
	if multisite {
		var val string
		err := db.QueryRowContext(ctx, "SELECT meta_value FROM `"+c.Prefix+"sitemeta` WHERE meta_key = 'active_sitewide_plugins' LIMIT 1").Scan(&val)
		if err == nil {
			add(val, true)
		}
	}
	return out, nil
}

func isMissingTable(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == 1146
}

// URLStore keeps the approved site addresses of each site
// (site-urls.json in the state directory); saves merge into the file as it
// is on disk.
type URLStore struct {
	path    string
	records map[string]URLRecord
	changed map[string]URLRecord
}

// URLRecord is the approved siteurl and home of the blogs of a site.
type URLRecord struct {
	URLs       map[string]string `json:"urls"`
	ApprovedAt time.Time         `json:"approved_at"`
}

// OpenURLStore reads the store of a state directory ("" = in memory).
func OpenURLStore(stateDir string) (*URLStore, error) {
	s := &URLStore{records: map[string]URLRecord{}, changed: map[string]URLRecord{}}
	if stateDir == "" {
		return s, nil
	}
	s.path = filepath.Join(stateDir, "site-urls.json")
	recs, err := readURLRecords(s.path)
	if err != nil {
		return nil, err
	}
	s.records = recs
	return s, nil
}

func readURLRecords(path string) (map[string]URLRecord, error) {
	recs := map[string]URLRecord{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return recs, nil
	}
	if err != nil {
		return nil, err
	}
	return recs, json.Unmarshal(data, &recs)
}

// Get returns the approved addresses of a site.
func (s *URLStore) Get(key string) (URLRecord, bool) {
	r, ok := s.records[key]
	return r, ok
}

// Set approves addresses.
func (s *URLStore) Set(key string, r URLRecord) {
	s.records[key] = r
	s.changed[key] = r
}

// Save writes the records changed by Set.
func (s *URLStore) Save() error {
	if s.path == "" || len(s.changed) == 0 {
		return nil
	}
	recs, err := readURLRecords(s.path)
	if err != nil {
		return err
	}
	for k, r := range s.changed {
		recs[k] = r
	}
	data, err := json.MarshalIndent(recs, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.changed = map[string]URLRecord{}
	return nil
}

// builderMetaKeys are the postmeta keys where page builders keep the
// content of pages: Elementor (and its Custom Code), Beaver Builder,
// Bricks, Oxygen, Breakdance, Themify, Cornerstone. Only these rows are
// read: postmeta has millions of rows on a shop.
var builderMetaKeys = []string{
	"_elementor_data", "_elementor_page_settings", "_elementor_code",
	"_fl_builder_data",
	"_bricks_page_content_2", "_bricks_page_header_2", "_bricks_page_footer_2",
	"ct_builder_shortcodes", "_ct_builder_json",
	"_breakdance_data",
	"_themify_builder_settings_json",
	"_cornerstone_data",
}

// scanBuilderMeta looks for injected code in the page builder data of a
// blog. Values in JSON (Elementor, Breakdance, Oxygen) are decoded first:
// their HTML is escaped there.
func scanBuilderMeta(ctx context.Context, db *sql.DB, b admins.Blog, suffix string, phpSig func([]byte) string) ([]Item, error) {
	cond, likeArgs := likeClause("m.meta_value")
	keys := make([]string, len(builderMetaKeys))
	for i := range keys {
		keys[i] = "?"
	}
	// The keys come first in the query, then the LIKE patterns.
	args := append(toAny(builderMetaKeys), likeArgs...)
	rows, err := db.QueryContext(ctx, "SELECT m.post_id, p.post_type, p.post_title, m.meta_key, m.meta_value FROM `"+b.Prefix+"postmeta` m"+
		" JOIN `"+b.Prefix+"posts` p ON p.ID = m.post_id"+
		" WHERE m.meta_key IN ("+strings.Join(keys, ", ")+") AND p.post_status NOT IN ('trash', 'auto-draft') AND p.post_type <> 'revision' AND "+cond+
		" ORDER BY m.meta_id LIMIT "+strconv.Itoa(maxPostRows), args...)
	if isMissingTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var id int64
		var typ, title, key string
		var val sql.NullString
		if err := rows.Scan(&id, &typ, &title, &key, &val); err != nil {
			return out, err
		}
		if inj, ok := Scan(decodeJSONStrings(val.String), phpSig); ok {
			out = append(out, Item{Where: fmt.Sprintf("%s %d “%s” (%s)%s", typ, id, shorten(title, 60), key, suffix), Injection: inj})
		}
	}
	return out, rows.Err()
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// decodeJSONStrings returns the strings of a JSON value one per line, or
// the value as it is when it is not JSON.
func decodeJSONStrings(s string) string {
	t := strings.TrimSpace(s)
	if t == "" || (t[0] != '[' && t[0] != '{') {
		return s
	}
	var v any
	if json.Unmarshal([]byte(t), &v) != nil {
		return s
	}
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			b.WriteString(x)
			b.WriteByte('\n')
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			// In key order: the excerpt must not change between scans.
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(v)
	return b.String()
}

// CronEvents are the scheduled events of a blog.
type CronEvents struct {
	Blog admins.Blog
	// Hooks are the hook names, sorted.
	Hooks []string
	// Raw is the serialized option, for the signatures.
	Raw string
}

// reCronHook finds the hooks in the serialized cron option: each hook is
// an array keyed by the md5 of its arguments.
var reCronHook = regexp.MustCompile(`s:\d+:"([^"]{1,200})";a:\d+:\{s:32:"[0-9a-f]{32}";`)

// Cron reads the scheduled events (the cron option) of every blog.
func Cron(ctx context.Context, db *sql.DB, blogs []admins.Blog) ([]CronEvents, error) {
	var out []CronEvents
	for _, b := range blogs {
		var raw string
		err := db.QueryRowContext(ctx, "SELECT option_value FROM `"+b.Prefix+"options` WHERE option_name = 'cron'").Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) || isMissingTable(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		seen := map[string]bool{}
		ev := CronEvents{Blog: b, Raw: raw}
		for _, m := range reCronHook.FindAllStringSubmatch(raw, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				ev.Hooks = append(ev.Hooks, m[1])
			}
		}
		sort.Strings(ev.Hooks)
		out = append(out, ev)
	}
	return out, nil
}
