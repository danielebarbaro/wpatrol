package checks

import (
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
)

func TestIgnore(t *testing.T) {
	rep := Report{Findings: []findings.Finding{
		{Path: "/home/a/webapps/shop/wp-content/uploads/legacy/tool.php"},
		{Path: "/home/b/webapps/blog/wp-content/uploads/my-cache/x/y.php"},
		{Path: "/home/b/webapps/blog/wp-includes/load.php"},
		{Path: ""}, // summaries are never ignored
	}}
	Ignore(&rep, NormalizeIgnore([]string{
		"wp-content/uploads/my-cache/**",
		"/home/a/webapps/shop/wp-content/uploads/legacy/tool.php",
		"  ",
	}))
	if rep.Ignored != 2 || len(rep.Findings) != 2 || rep.Findings[0].Path != "/home/b/webapps/blog/wp-includes/load.php" {
		t.Errorf("unexpected result: ignored %d, kept %+v", rep.Ignored, rep.Findings)
	}
}
