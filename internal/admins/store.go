package admins

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
)

// Record is the approved snapshot of a site.
type Record struct {
	Approved   Snapshot  `json:"approved"`
	ApprovedAt time.Time `json:"approved_at"`
	// Initial is set when the snapshot was recorded by the first check,
	// not approved by someone.
	Initial bool `json:"initial,omitempty"`
}

// Store keeps the approved snapshots in the state directory
// (admins.json). Saves merge the records changed by this process into the
// file as it is on disk, so that a scan and an approval running at the same
// time do not undo each other.
type Store struct {
	path    string
	records map[string]Record
	changed map[string]Record
}

// StoreFile is the name of the file in the state directory.
const StoreFile = "admins.json"

// OpenStore reads the store of the state directory ("" = in memory only).
func OpenStore(stateDir string) (*Store, error) {
	s := &Store{records: map[string]Record{}, changed: map[string]Record{}}
	if stateDir == "" {
		return s, nil
	}
	s.path = filepath.Join(stateDir, StoreFile)
	recs, err := readRecords(s.path)
	if err != nil {
		return nil, err
	}
	s.records = recs
	return s, nil
}

func readRecords(path string) (map[string]Record, error) {
	recs := map[string]Record{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return recs, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

// Get returns the approved snapshot of a site.
func (s *Store) Get(key string) (Record, bool) {
	r, ok := s.records[key]
	return r, ok
}

// Set records a snapshot as approved.
func (s *Store) Set(key string, r Record) {
	s.records[key] = r
	s.changed[key] = r
}

// Save writes the records changed by Set.
func (s *Store) Save() error {
	if s.path == "" || len(s.changed) == 0 {
		return nil
	}
	recs, err := readRecords(s.path)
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
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".admins-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	s.changed = map[string]Record{}
	return nil
}

var reRelease = regexp.MustCompile(`/releases/[^/]+(/|$)`)

// Key identifies a site in the store. Deployments with releases
// (releases/<n>, with "current" pointing to the live one) keep the same
// key across deploys.
func Key(site discovery.Site) string { return keyOf(site.WebRoot) }

func keyOf(webRoot string) string {
	return reRelease.ReplaceAllString(filepath.ToSlash(webRoot), "/current$1")
}
