package integrity

import (
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Component is the recorded reference of a plugin, a theme or the
// mu-plugins of a site that wordpress.org cannot verify.
type Component struct {
	Version string
	// Release is the deployment release the reference was taken in
	// (releases/<n> of Deployer and Capistrano): a deploy is a legitimate
	// change, like a new version.
	Release  string
	Recorded time.Time
	// Files maps a relative path to its SHA-256.
	Files map[string]string
}

// Baseline holds the references of one site, in its own file of the
// state directory.
type Baseline struct {
	path       string
	Components map[string]Component
	dirty      bool
}

const baselineVersion = 1

type baselineFile struct {
	Version    int
	Components map[string]Component
}

// OpenBaseline reads the references of the site identified by key
// (dir "" = in memory only).
func OpenBaseline(dir, key string) (*Baseline, error) {
	b := &Baseline{Components: map[string]Component{}}
	if dir == "" {
		return b, nil
	}
	sum := sha256.Sum256([]byte(key))
	b.path = filepath.Join(dir, hex.EncodeToString(sum[:8])+".gob")
	f, err := os.Open(b.path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var bf baselineFile
	if err := gob.NewDecoder(f).Decode(&bf); err != nil || bf.Version != baselineVersion {
		return b, nil // unreadable: recorded again
	}
	if bf.Components != nil {
		b.Components = bf.Components
	}
	return b, nil
}

// Get returns the reference of a component ("plugin/<slug>",
// "theme/<slug>", "mu-plugins").
func (b *Baseline) Get(key string) (Component, bool) {
	c, ok := b.Components[key]
	return c, ok
}

// Set records a reference.
func (b *Baseline) Set(key string, c Component) {
	b.Components[key] = c
	b.dirty = true
}

// Keep drops the components not in keys (plugins and themes removed).
func (b *Baseline) Keep(keys map[string]bool) {
	for k := range b.Components {
		if !keys[k] {
			delete(b.Components, k)
			b.dirty = true
		}
	}
}

// Save writes the references when they changed.
func (b *Baseline) Save() error {
	if b.path == "" || !b.dirty {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(b.path), ".baseline-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := gob.NewEncoder(tmp).Encode(baselineFile{Version: baselineVersion, Components: b.Components}); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), b.path); err != nil {
		return err
	}
	b.dirty = false
	return nil
}
