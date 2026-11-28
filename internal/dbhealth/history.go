// Package dbhealth measures the database of a site at every scan and
// compares it with its own history: a sudden growth of users, published
// posts or options is a sign of spam or of an attack, whatever the size of
// the site.
package dbhealth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Sample is what was measured on a day (the last scan of the day).
type Sample struct {
	Day string `json:"day"` // 2006-01-02, local time
	// Counts are the watched numbers: "users", "1/posts", "1/options".
	Counts map[string]int64 `json:"counts"`
	// Tables are the sizes of the tables, in bytes.
	Tables map[string]int64 `json:"tables,omitempty"`
}

// History is the measures of a site, one sample per day.
type History struct {
	Samples []Sample `json:"samples"`
	// OrphansChecked is when the slower queries (orphaned metadata) last
	// ran.
	OrphansChecked time.Time `json:"orphans_checked,omitempty"`
	// Orphans are their results, kept until the next run.
	Orphans map[string]int64 `json:"orphans,omitempty"`
}

// keepDays bounds the history.
const keepDays = 60

// Path is the history file of a site in the state directory.
func Path(stateDir, siteKey string) string {
	sum := sha256.Sum256([]byte(siteKey))
	return filepath.Join(stateDir, "db-history", hex.EncodeToString(sum[:8])+".json")
}

// Load reads a history; a missing file is an empty one.
func Load(path string) (*History, error) {
	h := &History{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	return h, json.Unmarshal(data, h)
}

// Save writes a history atomically.
func (h *History) Save(path string) error {
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Record stores today's sample, replacing an earlier one of the same day,
// and drops samples older than keepDays.
func (h *History) Record(s Sample, now time.Time) {
	out := h.Samples[:0]
	limit := now.AddDate(0, 0, -keepDays).Format("2006-01-02")
	for _, old := range h.Samples {
		if old.Day != s.Day && old.Day >= limit {
			out = append(out, old)
		}
	}
	h.Samples = append(out, s)
	sort.Slice(h.Samples, func(i, j int) bool { return h.Samples[i].Day < h.Samples[j].Day })
}

// Before returns the samples of the days before day, oldest first.
func (h *History) Before(day string) []Sample {
	var out []Sample
	for _, s := range h.Samples {
		if s.Day < day {
			out = append(out, s)
		}
	}
	return out
}

// Growth is an unusual growth of a number.
type Growth struct {
	// Baseline is the value at the end of the last day before today.
	Baseline, Current int64
	// Usual is the largest growth per day of the previous weeks.
	Usual int64
}

// Rules of an unusual growth: at least minDays of history, a growth of at
// least the minimum and more than factor times the largest daily growth of
// the last window days. The largest, not the average: imports, campaigns
// and sales seen in the last month are part of what is usual for the site.
const (
	minDays = 7
	window  = 30
	factor  = 5
)

// Unusual tells whether current, measured on today, grew unusually since
// the previous days.
func Unusual(previous []Sample, key string, current, minimum int64, today time.Time) (Growth, bool) {
	var days []time.Time
	var vals []int64
	for _, s := range previous {
		v, ok := s.Counts[key]
		if !ok {
			continue
		}
		d, err := time.Parse("2006-01-02", s.Day)
		if err != nil {
			continue
		}
		days = append(days, d)
		vals = append(vals, v)
	}
	if len(vals) < minDays {
		return Growth{}, false // still learning what is normal
	}
	if len(vals) > window+1 {
		days, vals = days[len(days)-window-1:], vals[len(vals)-window-1:]
	}
	var usual int64
	for i := 1; i < len(vals); i++ {
		gap := int64(days[i].Sub(days[i-1]).Hours()/24 + 0.5)
		if gap < 1 {
			gap = 1
		}
		if d := (vals[i] - vals[i-1]) / gap; d > usual {
			usual = d
		}
	}
	g := Growth{Baseline: vals[len(vals)-1], Current: current, Usual: usual}
	// Days without scans: the growth is spread over them.
	gap := int64(today.Sub(days[len(days)-1]).Hours()/24 + 0.5)
	if gap < 1 {
		gap = 1
	}
	delta := current - g.Baseline
	return g, delta >= minimum && delta/gap > factor*max(usual, 1)
}
