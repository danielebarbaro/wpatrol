// Command sign creates a minisign signature for a release file. It is run by
// GoReleaser during a release (see .goreleaser.yaml) and is not part of the
// wpatrol binary.
//
// Usage: go run ./tools/sign <file> <signature-file>
//
// Environment:
//
//	MINISIGN_KEY_FILE   path of the minisign secret key
//	MINISIGN_PASSWORD   password of the key (empty for an unencrypted key)
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"aead.dev/minisign"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: sign <file> <signature-file>")
	}
	keyPath := os.Getenv("MINISIGN_KEY_FILE")
	if keyPath == "" {
		return fmt.Errorf("MINISIGN_KEY_FILE is not set")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	var key minisign.PrivateKey
	if minisign.IsEncrypted(raw) {
		key, err = minisign.DecryptKey(os.Getenv("MINISIGN_PASSWORD"), raw)
		if err != nil {
			return fmt.Errorf("decrypting the key (check MINISIGN_PASSWORD): %w", err)
		}
	} else if err := key.UnmarshalText(raw); err != nil {
		return fmt.Errorf("reading the key: %w", err)
	}

	message, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	name := filepath.Base(args[0])
	trusted := fmt.Sprintf("timestamp:%d\tfile:%s", time.Now().Unix(), name)
	sig := minisign.SignWithComments(key, message, trusted, "signature from wpatrol release key")
	if err := os.WriteFile(args[1], sig, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s with key %016X\n", name, key.ID())
	return nil
}
