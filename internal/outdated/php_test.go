package outdated

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
)

func TestPools(t *testing.T) {
	root := t.TempDir()
	w := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	w("etc/php83rc/fpm.d/shop-example.conf", "[shop-example]\nuser = shop\n")                                                               // RunCloud
	w("opt/plesk/php/8.1/etc/php-fpm.d/blog.example.com.conf", "[blog.example.com]\nuser = blog\n")                                         // Plesk
	w("etc/php/8.2/fpm/pool.d/legacy.conf", "[legacy]\nuser = legacy\n; comment\nphp_admin_value[open_basedir] = \"/srv/legacy/:/tmp/\"\n") // Ubuntu
	w("etc/opt/remi/php74/php-fpm.d/old.conf", "[old]\nuser = old\n")                                                                       // Remi
	pools := Pools(root)
	if len(pools) != 4 {
		t.Fatalf("pools: %+v", pools)
	}
	for _, c := range []struct {
		site discovery.Site
		want string
	}{
		{discovery.Site{Name: "shop-example"}, "8.3"},
		{discovery.Site{Name: "blog.example.com"}, "8.1"},
		{discovery.Site{Name: "x", WebRoot: "/srv/legacy/public"}, "8.2"},
		{discovery.Site{Name: "y", Owner: "old"}, "7.4"},
		{discovery.Site{Name: "z", Owner: "nobody"}, ""},
	} {
		if got := strings.Join(SitePHP(pools, c.site), ","); got != c.want {
			t.Errorf("%+v: %q, want %q", c.site, got, c.want)
		}
	}
}

func TestPHPEnd(t *testing.T) {
	for branch, want := range map[string]string{"8.1": "2025-12-31", "8.4": "2028-12-31", "7.2": "2021-12-06", "5.6": "2021-12-06", "9.0": ""} {
		end, ok := PHPEnd(branch)
		got := ""
		if ok {
			got = end.Format("2006-01-02")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", branch, got, want)
		}
	}
}
