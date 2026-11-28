package vulns

import (
	"strings"
	"testing"
)

// The headers of plugins and themes are read from files of the site.
func FuzzHeader(f *testing.F) {
	for _, s := range []string{
		"<?php\n/**\n * Plugin Name: Shop\n * Version: 1.2.3\n */",
		"/*\nTheme Name: T\nVersion: 2.0 */",
		"Version:", "*/", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, name := range []string{"Plugin Name", "Theme Name", "Version"} {
			header(s, name)
		}
	})
}

// The vulnerability feed is downloaded from the network.
func FuzzParseFeed(f *testing.F) {
	for _, s := range []string{
		`{}`, `[]`, `{"x":{"title":"t","software":[{"type":"plugin","slug":"s","affected_versions":{"*-1.0":{"from_version":"*","from_inclusive":true,"to_version":"1.0","to_inclusive":true}},"patched_versions":["1.1"]}],"cvss":{"score":9.8}}}`,
		`{"x":`, `{"x":{"software":[{}]}}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Parse(strings.NewReader(s))
	})
}
