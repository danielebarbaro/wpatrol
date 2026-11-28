package dbscan

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// CronRecord is the approved list of scheduled hooks of a site, keyed
// "blog/hook".
type CronRecord struct {
	Hooks      []string  `json:"hooks"`
	ApprovedAt time.Time `json:"approved_at"`
}

// CronStore keeps the approved hooks of each site (cron-hooks.json in the
// state directory); saves merge into the file as it is on disk.
type CronStore struct {
	path    string
	records map[string]CronRecord
	changed map[string]CronRecord
}

// OpenCronStore reads the store of a state directory ("" = in memory).
func OpenCronStore(stateDir string) (*CronStore, error) {
	s := &CronStore{records: map[string]CronRecord{}, changed: map[string]CronRecord{}}
	if stateDir == "" {
		return s, nil
	}
	s.path = filepath.Join(stateDir, "cron-hooks.json")
	recs, err := readJSON[CronRecord](s.path)
	if err != nil {
		return nil, err
	}
	s.records = recs
	return s, nil
}

// Get returns the approved hooks of a site.
func (s *CronStore) Get(key string) (CronRecord, bool) {
	r, ok := s.records[key]
	return r, ok
}

// Set approves hooks.
func (s *CronStore) Set(key string, r CronRecord) {
	s.records[key] = r
	s.changed[key] = r
}

// Save writes the records changed by Set.
func (s *CronStore) Save() error {
	if s.path == "" || len(s.changed) == 0 {
		return nil
	}
	recs, err := readJSON[CronRecord](s.path)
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
	s.changed = map[string]CronRecord{}
	return nil
}

func readJSON[T any](path string) (map[string]T, error) {
	recs := map[string]T{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return recs, nil
	}
	if err != nil {
		return nil, err
	}
	return recs, json.Unmarshal(data, &recs)
}
