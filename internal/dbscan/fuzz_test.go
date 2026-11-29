package dbscan

import "testing"

// Options, posts and page builder data can be written by anyone who can
// post a comment or exploit a plugin.
func FuzzScan(f *testing.F) {
	for _, s := range []string{
		`<script>eval(atob('ZG9jdW1lbnQud3JpdGUoMSk='))</script>`,
		`<iframe src="https://example.invalid" style="display:none"></iframe>`,
		`[{"settings":{"html":"<script src=\"https:\/\/203.0.113.9\/j.js\"><\/script>"}}]`,
		`a:1:{s:4:"cron";a:1:{s:32:"40cd750bba9870f18aada2478b24840a";a:0:{}}}`,
		"", "[", "{", `"\u`, "_0x1234 _0x1234",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Scan(s, nil)
		decodeJSONStrings(s)
		reCronHook.FindAllStringSubmatch(s, -1)
	})
}
