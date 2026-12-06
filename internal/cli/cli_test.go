package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestSitesJSON(t *testing.T) {
	root := t.TempDir()
	core := filepath.Join(root, "site")
	for _, p := range []string{"wp-includes", "wp-content/plugins", "wp-content/themes"} {
		if err := os.MkdirAll(filepath.Join(core, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"wp-includes/version.php": "<?php $wp_version = '6.8.3';",
		"wp-settings.php":         "<?php",
		"wp-config.php":           "<?php",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(core, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out, err := run(t, "sites", "--root", root, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res discovery.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(res.Sites) != 1 || res.Sites[0].Version != "6.8.3" {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestUnknownFlagFails(t *testing.T) {
	if _, err := run(t, "sites", "--nope"); err == nil {
		t.Error("expected an error for an unknown flag")
	}
}

func TestColorModes(t *testing.T) {
	root := t.TempDir()
	plain, _ := run(t, "scan", "--root", root, "--color", "never")
	if strings.Contains(plain, "\x1b[") || strings.Contains(plain, "✅") {
		t.Errorf("plain output contains colors or emoji: %q", plain)
	}
	// A bytes.Buffer is not a terminal: auto must stay plain.
	auto, _ := run(t, "scan", "--root", root)
	if strings.Contains(auto, "\x1b[") {
		t.Errorf("auto mode colored non-terminal output: %q", auto)
	}
	colored, _ := run(t, "scan", "--root", root, "--color", "always")
	if !strings.Contains(colored, "\x1b[") || !strings.Contains(colored, "✅") {
		t.Errorf("colored output lacks colors or emoji: %q", colored)
	}
	if _, err := run(t, "scan", "--color", "bogus"); err == nil {
		t.Error("expected an error for an invalid --color value")
	}
}

// The tests run as root or not depending on the machine (CI does not run as
// root): they use root's defaults.
func TestMain(m *testing.M) {
	config.UserMode = func() bool { return false }
	os.Exit(m.Run())
}

func TestScanOutputFileAndSchedule(t *testing.T) {
	out := filepath.Join(t.TempDir(), "last-scan.txt")
	cfg := filepath.Join(t.TempDir(), "config.yaml") // no channels
	os.WriteFile(cfg, nil, 0o600)
	// Not due: nothing runs and the file of the last scan is kept.
	os.WriteFile(out, []byte("previous scan"), 0o600)
	if _, err := run(t, "scan", "--root", t.TempDir(), "--scheduled", "03:00@Mars/Base", "--output-file", out); err == nil {
		t.Error("an invalid time zone must be an error")
	}
	notNow := time.Now().Add(-2 * time.Hour).UTC().Format("15:04")
	if _, err := run(t, "scan", "--root", t.TempDir(), "--scheduled", notNow+"@UTC", "--output-file", out); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(out); string(data) != "previous scan" {
		t.Errorf("file changed by a scan that did not run: %q", data)
	}
	// Due: the output goes to the file, errors too.
	now := time.Now().UTC().Format("15:04")
	run(t, "scan", "--config", cfg, "--root", t.TempDir(), "--notify", "--scheduled", now+"@UTC", "--output-file", out)
	if data, _ := os.ReadFile(out); !strings.Contains(string(data), "error: --notify: no notification channel") {
		t.Errorf("error not written to the file: %q", data)
	}
}

func TestScanHeartbeat(t *testing.T) {
	var beats []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		beats = append(beats, r.URL.Query().Get("status")+": "+r.URL.Query().Get("msg"))
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	// Email to a closed port: nothing to send succeeds, a message fails.
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`
state_dir: %s
discovery: {roots: [%s]}
notify:
  update_check: false
  summary: off
  email: {host: 127.0.0.1, port: 1, security: none, from: a@example.com, to: [b@example.com]}
heartbeat:
  url: %s/push?status={status}&msg={message}
`, t.TempDir(), t.TempDir(), srv.URL)), 0o600)

	run(t, "scan", "--config", cfg, "--notify")
	run(t, "scan", "--config", cfg, "--notify", "--summary")
	// A partial scan is not the scheduled one: no heartbeat.
	run(t, "scan", "--config", cfg, "--notify", "--root", t.TempDir())

	if len(beats) != 2 || beats[0] != "up: 0 site(s), 0 finding(s)" || !strings.HasPrefix(beats[1], "down: notification failed: ") {
		t.Errorf("unexpected heartbeats:\n%s", strings.Join(beats, "\n"))
	}
}

func TestScanSeverityFlag(t *testing.T) {
	if _, err := run(t, "scan", "--root", t.TempDir(), "--severity", "urgent"); err == nil || !strings.Contains(err.Error(), "--severity") {
		t.Errorf("an unknown severity must be an error: %v", err)
	}
	if _, err := run(t, "scan", "--root", t.TempDir(), "--severity", "critical"); err != nil {
		t.Errorf("valid severity: %v", err)
	}
}
