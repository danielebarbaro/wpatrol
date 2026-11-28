package checks

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

type fakeCheck struct{ id string }

func (f fakeCheck) ID() string { return f.id }
func (f fakeCheck) Run(_ context.Context, s discovery.Site) ([]findings.Finding, error) {
	return []findings.Finding{{Severity: findings.Low, Check: f.id, Site: s.WebRoot, Message: "x"}}, nil
}

func TestSkips(t *testing.T) {
	sites := []discovery.Site{
		{Name: "docker-site", WebRoot: "/home/a/webapps/docker-site"},
		{Name: "legacy", WebRoot: "/home/acme/webapps/legacy/releases/17", ProjectRoot: "/home/acme/webapps/legacy/releases/17"},
		{Name: "shop", WebRoot: "/srv/shop/web", ProjectRoot: "/srv/shop"},
		{Name: "other", WebRoot: "/home/acme/webapps/legacy-two"},
	}
	skips := NewSkips([]config.Skip{
		{Check: "admin-users", Sites: []string{"docker-site", "/home/acme/webapps/legacy", "gone-site"}, Reason: "database in a container"},
		{Check: "permissions", Sites: []string{"/srv/shop/"}},
	})
	rep := RunWith(context.Background(), discovery.Result{Sites: sites},
		[]Check{fakeCheck{"admin-users"}, fakeCheck{"permissions"}}, skips)

	var got []string
	for _, e := range rep.Excluded {
		got = append(got, e.Check+" "+e.Site+" "+e.Reason)
	}
	want := []string{
		"admin-users /home/a/webapps/docker-site database in a container",
		"admin-users /home/acme/webapps/legacy/releases/17 database in a container",
		"permissions /srv/shop/web ",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("excluded:\n%q\nwant\n%q", got, want)
	}
	if len(rep.Findings) != 2*len(sites)-len(want) {
		t.Errorf("%d findings", len(rep.Findings))
	}
	if u := skips.Unused(); !reflect.DeepEqual(u, []string{"admin-users: gone-site"}) {
		t.Errorf("unused: %v", u)
	}
	// Without skips nothing is excluded.
	if rep := Run(context.Background(), discovery.Result{Sites: sites}, []Check{fakeCheck{"x"}}); len(rep.Excluded) != 0 || len(rep.Findings) != len(sites) {
		t.Errorf("Run: %+v", rep)
	}
}

// Every check can be named in skip.
func TestCheckIDsKnown(t *testing.T) {
	env := NewEnv()
	env.HTTPChecks, env.WordfenceKey = true, "key"
	var ids []string
	for _, c := range Default(env) {
		ids = append(ids, c.ID())
	}
	known := append([]string(nil), config.CheckIDs...)
	sort.Strings(ids)
	sort.Strings(known)
	if !reflect.DeepEqual(ids, known) {
		t.Errorf("checks %v, config.CheckIDs %v", ids, known)
	}
}
