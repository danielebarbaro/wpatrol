package update

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aead.dev/minisign"
)

func TestBuiltInPublicKey(t *testing.T) {
	var pub minisign.PublicKey
	if err := pub.UnmarshalText([]byte(PublicKey)); err != nil {
		t.Fatalf("the built-in public key does not parse: %v", err)
	}
	if got := fmt.Sprintf("%016X", pub.ID()); got != "0C0C2DF3C73B7A97" {
		t.Errorf("key ID = %s, want 0C0C2DF3C73B7A97", got)
	}
}

// fakeRelease serves a release signed with priv. tamper changes the binary
// after the checksums were computed.
func fakeRelease(t *testing.T, priv minisign.PrivateKey, bin []byte, tamper bool) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(bin)
	sums := fmt.Sprintf("%s  wpatrol_linux_amd64\n%s  install.sh\n", hex.EncodeToString(sum[:]), strings.Repeat("0", 64))
	sig := minisign.Sign(priv, []byte(sums))
	served := bin
	if tamper {
		served = append([]byte{}, bin...)
		served[0] ^= 0xff
	}
	files := map[string][]byte{
		"/repos/acme/releases/releases/latest":                          []byte(`{"tag_name":"v1.2.0"}`),
		"/acme/releases/releases/download/v1.2.0/checksums.txt":         []byte(sums),
		"/acme/releases/releases/download/v1.2.0/checksums.txt.minisig": sig,
		"/acme/releases/releases/download/v1.2.0/wpatrol_linux_amd64":   served,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testUpdater(srv *httptest.Server, pub minisign.PublicKey) *Updater {
	key, _ := pub.MarshalText()
	return &Updater{HTTP: srv.Client(), APIBase: srv.URL, DownloadBase: srv.URL, Repository: "acme/releases", PublicKey: string(key)}
}

func TestDownloadVerified(t *testing.T) {
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bin := []byte("\x7fELF new wpatrol binary")
	u := testUpdater(fakeRelease(t, priv, bin, false), pub)

	tag, err := u.Latest(context.Background())
	if err != nil || tag != "v1.2.0" {
		t.Fatalf("latest = %q, %v", tag, err)
	}
	got, err := u.Download(context.Background(), tag, "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(bin) {
		t.Error("downloaded binary differs")
	}
	if _, err := u.Download(context.Background(), tag, "linux", "riscv64"); err == nil {
		t.Error("expected an error for an unsupported platform")
	}
}

func TestDownloadRejectsOtherKey(t *testing.T) {
	_, priv, _ := minisign.GenerateKey(rand.Reader)
	otherPub, _, _ := minisign.GenerateKey(rand.Reader)
	u := testUpdater(fakeRelease(t, priv, []byte("bin"), false), otherPub)
	_, err := u.Download(context.Background(), "v1.2.0", "linux", "amd64")
	if err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Errorf("expected a signature error, got %v", err)
	}
}

func TestDownloadRejectsTamperedBinary(t *testing.T) {
	pub, priv, _ := minisign.GenerateKey(rand.Reader)
	u := testUpdater(fakeRelease(t, priv, []byte("genuine binary"), true), pub)
	_, err := u.Download(context.Background(), "v1.2.0", "linux", "amd64")
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("expected a checksum error, got %v", err)
	}
}

func TestInstallAndRollback(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "wpatrol")
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Install(bin, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(bin); string(data) != "new" {
		t.Errorf("binary = %q", data)
	}
	if info, _ := os.Stat(bin); info.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v", info.Mode())
	}
	if data, _ := os.ReadFile(PrevPath(bin)); string(data) != "old" {
		t.Errorf("previous = %q", data)
	}
	if err := Rollback(bin); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(bin); string(data) != "old" {
		t.Errorf("after rollback = %q", data)
	}
	if err := Rollback(bin); err == nil {
		t.Error("expected an error with nothing to roll back")
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v0.2.0", "0.1.9", true},
		{"v0.10.0", "v0.9.0", true},
		{"v1.0.0", "v1.0.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v0.1.0", "dev", true},
		{"dev", "v0.1.0", false},
		{"v0.1.0", "v0.1.0-3-gabc", true},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestLatestViaRedirectWhenAPIIsDown(t *testing.T) {
	apiCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/acme/releases/releases/latest":
			http.Redirect(w, r, "/acme/releases/releases/tag/v1.3.0", http.StatusFound)
		case "/repos/acme/releases/releases/latest":
			apiCalls++
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := &Updater{HTTP: srv.Client(), APIBase: srv.URL, DownloadBase: srv.URL, Repository: "acme/releases"}
	tag, err := u.Latest(context.Background())
	if err != nil || tag != "v1.3.0" {
		t.Fatalf("latest = %q, %v", tag, err)
	}
	if apiCalls != 0 {
		t.Errorf("the API should not be called when the redirect works (%d calls)", apiCalls)
	}
}

func TestRetryOnServerErrors(t *testing.T) {
	saved := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { retryDelays = saved }()

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u := &Updater{HTTP: srv.Client()}
	data, err := u.get(context.Background(), srv.URL+"/file", 100)
	if err != nil || string(data) != "ok" || calls != 3 {
		t.Fatalf("data %q, err %v, calls %d", data, err, calls)
	}

	// 404 is permanent: no retry.
	calls = 0
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.NotFound(w, r)
	}))
	defer srv404.Close()
	if _, err := u.get(context.Background(), srv404.URL+"/x", 100); err == nil || calls != 1 {
		t.Errorf("err %v, calls %d", err, calls)
	}
}

func TestLatestFallsBackToAPI(t *testing.T) {
	saved := retryDelays
	retryDelays = nil
	defer func() { retryDelays = saved }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/releases/releases/latest" {
			w.Write([]byte(`{"tag_name":"v1.4.0"}`))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	u := &Updater{HTTP: srv.Client(), APIBase: srv.URL, DownloadBase: srv.URL, Repository: "acme/releases"}
	if tag, err := u.Latest(context.Background()); err != nil || tag != "v1.4.0" {
		t.Fatalf("latest = %q, %v", tag, err)
	}
}
