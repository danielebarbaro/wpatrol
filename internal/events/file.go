package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// File appends events to a file, one JSON object per line (what Wazuh
// reads with log_format json). When the file grows past MaxSize it is
// renamed to .1 (older copies to .2, .3) and a new one is started:
// collectors notice the rotation and read the new file from the start.
type File struct {
	Path    string
	MaxSize int64
	Keep    int
}

// DefaultMaxSize and DefaultKeep bound the space used by the events file.
const (
	DefaultMaxSize = 10 << 20
	DefaultKeep    = 3
)

func (f File) Write(events []Event) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o750); err != nil {
		return err
	}
	if err := f.rotate(int64(buf.Len())); err != nil {
		return fmt.Errorf("rotating %s: %w", f.Path, err)
	}
	// The messages can name administrators: readable by the owner only.
	out, err := os.OpenFile(f.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (f File) rotate(adding int64) error {
	max, keep := f.MaxSize, f.Keep
	if max <= 0 {
		max = DefaultMaxSize
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	info, err := os.Stat(f.Path)
	if err != nil || info.Size() == 0 || info.Size()+adding <= max {
		return nil
	}
	os.Remove(fmt.Sprintf("%s.%d", f.Path, keep))
	for i := keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", f.Path, i), fmt.Sprintf("%s.%d", f.Path, i+1))
	}
	return os.Rename(f.Path, f.Path+".1")
}
