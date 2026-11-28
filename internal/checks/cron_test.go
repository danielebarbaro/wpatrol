package checks

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestLocateHooks(t *testing.T) {
	content := t.TempDir()
	p := func(rel string) string { return filepath.Join(content, filepath.FromSlash(rel)) }
	write(t, p("mu-plugins/hosting.php"), "<?php add_action('hosting_purge', 'f');")
	write(t, p("object-cache.php"), "<?php // flush on 'cache_flush_event'")
	write(t, p("wp-cache-helper.php"), "<?php add_action('wp_maintenance_check', 'g');")
	write(t, p("uploads/2026/11/x.php"), "<?php add_action('wp_maintenance_check', 'g');")
	write(t, p("uploads/2026/11/notes.txt"), "wp_maintenance_check")
	write(t, p("plugins/shop/shop.php"), "<?php add_action('shop_cleanup', 'h'); add_action('hosting_purge', 'f');")
	write(t, p("index.php"), "<?php // Silence is golden. shop_cleanup")
	write(t, p("cache/page.php"), "<?php shop_cleanup")

	got, err := locateHooks(context.Background(), content, []string{"hosting_purge", "cache_flush_event", "wp_maintenance_check", "shop_cleanup", "wp", "gone_hook"})
	if err != nil {
		t.Fatal(err)
	}
	flat := map[string][]string{}
	for h, places := range got {
		for _, pl := range places {
			rel, _ := filepath.Rel(content, pl.path)
			kind := "untrusted"
			if pl.trusted {
				kind = "trusted"
			}
			flat[h] = append(flat[h], filepath.ToSlash(rel)+" "+kind)
		}
		sort.Strings(flat[h])
	}
	want := map[string][]string{
		"hosting_purge":        {"mu-plugins/hosting.php trusted"},
		"cache_flush_event":    {"object-cache.php trusted"},
		"wp_maintenance_check": {"uploads/2026/11/x.php untrusted", "wp-cache-helper.php untrusted"},
	}
	if !reflect.DeepEqual(flat, want) {
		t.Errorf("got %v\nwant %v", flat, want)
	}
}

func TestBuckets(t *testing.T) {
	for n, want := range map[int64]string{1001: "more than 1,000", 9999: "more than 1,000", 10000: "more than 10,000", 2_500_000: "more than 1,000,000"} {
		if got := countBucket(n); got != want {
			t.Errorf("countBucket(%d) = %q", n, got)
		}
	}
	for n, want := range map[int64]string{900_000: "more than 800 KB", 3 << 20: "more than 2 MB", 200 << 20: "more than 100 MB"} {
		if got := sizeBucket(n); got != want {
			t.Errorf("sizeBucket(%d) = %q", n, got)
		}
	}
	if thousands(1234567) != "1,234,567" || thousands(12) != "12" {
		t.Error("thousands")
	}
}
