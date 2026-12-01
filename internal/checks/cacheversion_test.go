package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// signaturesFingerprint records, for the current cacheVersion, the
// fingerprint of signatures.go.
var signaturesFingerprint = map[string]string{
	"signatures-3": "262247d68eebde7f",
}

// TestCacheVersionFollowsSignatures fails when the signatures change
// without a new cacheVersion: results cached with the old signatures
// would be reused for unchanged files, so a fixed false positive would
// still be reported and a new signature would miss files already seen.
func TestCacheVersionFollowsSignatures(t *testing.T) {
	data, err := os.ReadFile("signatures.go")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	got := hex.EncodeToString(sum[:])[:16]
	if want := signaturesFingerprint[cacheVersion]; got != want {
		t.Fatalf("signatures.go changed (fingerprint %s): give cacheVersion in cache.go a new value, "+
			"and record the fingerprint for it in signaturesFingerprint", got)
	}
}
