package checks

import (
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
)

func TestCategories(t *testing.T) {
	f := func(sev findings.Severity, check, msg string) findings.Finding {
		return findings.Finding{Severity: sev, Check: check, Message: msg}
	}
	cases := []struct {
		f     findings.Finding
		cat   findings.Category
		level int // the lowest level that shows it
	}{
		{f(findings.Critical, "content-malware", "malware signature: WP-VCD"), findings.Compromise, 1},
		{f(findings.High, "admin-users", "new administrator \"x\""), findings.Compromise, 1},
		{f(findings.Medium, "database", "hidden iframe in the database"), findings.Compromise, 2},
		{f(findings.Low, "core-integrity", "3 truncated copies"), findings.Compromise, 4},
		{f(findings.Low, "admin-users", "2 administrators without two-factor authentication"), findings.Hygiene, 5},
		{f(findings.Low, "database", "active plugin \"x\" not found on disk"), findings.Maintenance, 5},
		{f(findings.High, "vulnerabilities", "plugin x 1.0: SQL injection"), findings.Exposure, 2},
		{f(findings.Medium, "sensitive-files", "archive inside the web root"), findings.Exposure, 3},
		{f(findings.High, "hardening", "secret keys left at their example value"), findings.Exposure, 2},
		{f(findings.Low, "hardening", "DISALLOW_FILE_EDIT is not set"), findings.Hygiene, 5},
		{f(findings.Low, "permissions", "runs as system user u like 2 other site(s) (a, b)"), findings.Hygiene, 5},
		{f(findings.High, "outdated", "WordPress 6.8.1 has security fixes that are not installed: update to 6.8.3"), findings.Exposure, 2},
		{f(findings.High, "outdated", "plugin \"x\" (x) was closed on wordpress.org on 2026-01-01 (reason: Security Issue): it gets…"), findings.Exposure, 2},
		{f(findings.Medium, "outdated", "plugin \"x\" (x) was closed on wordpress.org on 2026-01-01 (reason: Author Request): it gets…"), findings.Hygiene, 4},
		{f(findings.Medium, "outdated", "PHP 7.4, which runs this site, has not received security fixes since 2022-11-28"), findings.Hygiene, 4},
		{f(findings.Low, "http", "XML-RPC is on (xmlrpc.php)"), findings.Hygiene, 5},
		{f(findings.Medium, "db-health", "unusual growth of users on 2026-11-16"), findings.Hygiene, 4},
		{f(findings.Low, "db-health", "more than 1,000 expired transients"), findings.Maintenance, 5},
		{f(findings.Medium, "something-new", "x"), findings.Compromise, 2},
	}
	fs := make([]findings.Finding, len(cases))
	for i, c := range cases {
		fs[i] = c.f
	}
	Categorize(fs)
	for i, c := range cases {
		if fs[i].Category != c.cat {
			t.Errorf("%s %q: category %s, want %s", c.f.Check, c.f.Message, fs[i].Category, c.cat)
		}
		for level := findings.MinLevel; level <= findings.MaxLevel; level++ {
			if got, want := fs[i].AtLevel(level), level >= c.level; got != want {
				t.Errorf("%s %q at level %d: shown = %v", c.f.Check, c.f.Message, level, got)
			}
		}
	}

	rep := Report{Findings: fs}
	ApplyLevel(&rep, 3)
	if rep.Level != 3 || rep.BelowLevel+len(rep.Findings) != len(cases) {
		t.Errorf("level 3: %d shown, %d below", len(rep.Findings), rep.BelowLevel)
	}
	for _, f := range rep.Findings {
		if !f.AtLevel(3) {
			t.Errorf("shown below the level: %+v", f)
		}
	}
}
