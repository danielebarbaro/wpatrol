package dbscan

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestCronHooks(t *testing.T) {
	// The cron option of a real site, shortened; one event with arguments.
	raw := `a:4:{i:1763000000;a:2:{s:16:"wp_version_check";a:1:{s:32:"40cd750bba9870f18aada2478b24840a";a:3:{s:8:"schedule";s:10:"twicedaily";s:4:"args";a:0:{}s:8:"interval";i:43200;}}s:25:"action_scheduler_run_queue";a:1:{s:32:"0d04ed39571b55704c122d726248bbac";a:3:{s:8:"schedule";s:12:"every_minute";s:4:"args";a:1:{i:0;s:7:"WP Cron";}s:8:"interval";i:60;}}}i:1763003600;a:1:{s:16:"wp_version_check";a:1:{s:32:"6a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d";a:2:{s:8:"schedule";b:0;s:4:"args";a:1:{i:0;s:8:"schedule";}}}}s:7:"version";i:2;}`
	var hooks []string
	seen := map[string]bool{}
	for _, m := range reCronHook.FindAllStringSubmatch(raw, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			hooks = append(hooks, m[1])
		}
	}
	sort.Strings(hooks)
	if want := []string{"action_scheduler_run_queue", "wp_version_check"}; !reflect.DeepEqual(hooks, want) {
		t.Errorf("hooks %v, want %v", hooks, want)
	}
}

func TestDecodeJSONStrings(t *testing.T) {
	elementor := `[{"id":"a1","settings":{"z":"<script src=\"https:\/\/203.0.113.9\/j.js\"><\/script>","a":"text"},"elements":[]}]`
	got := decodeJSONStrings(elementor)
	if !strings.Contains(got, `<script src="https://203.0.113.9/j.js"></script>`) {
		t.Errorf("not decoded: %q", got)
	}
	for i := 0; i < 20; i++ {
		if decodeJSONStrings(elementor) != got {
			t.Fatal("order changes between calls")
		}
	}
	if s := `a:1:{s:4:"html";s:3:"<p>";}`; decodeJSONStrings(s) != s {
		t.Error("serialized value changed")
	}
}
