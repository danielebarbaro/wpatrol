package admins

import (
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
)

func defaultRoles() map[string]map[string]bool {
	return map[string]map[string]bool{
		"administrator": {"manage_options": true, "install_plugins": true, "edit_users": true, "read": true},
		"editor":        {"edit_posts": true, "unfiltered_html": true, "read": true},
		"subscriber":    {"read": true},
		// WooCommerce: shop managers may edit customers only.
		"shop_manager": {"edit_users": true, "manage_woocommerce": true, "read": true},
	}
}

func singleSite() *Raw {
	return &Raw{
		Blogs: []Blog{{ID: 1, Prefix: "wp_"}},
		Roles: map[int64]map[string]map[string]bool{1: defaultRoles()},
		Caps: []CapRow{
			{User: 1, Blog: 1, Caps: map[string]any{"administrator": true}},
			{User: 2, Blog: 1, Caps: map[string]any{"editor": true}},
			{User: 3, Blog: 1, Caps: map[string]any{"shop_manager": true}},
			{User: 4, Blog: 1, Caps: map[string]any{"subscriber": true, "install_plugins": true}}, // granted directly
			{User: 5, Blog: 1, Caps: map[string]any{"administrator": false}},
		},
		Users: map[int64]User{1: {"admin", "admin@example.com"}, 2: {"ed", "ed@example.com"}, 3: {"shop", "shop@example.com"},
			4: {"sneaky", "x@example.net"}, 5: {"former", "f@example.com"}},
	}
}

func TestCompute(t *testing.T) {
	s := Compute(singleSite())
	if len(s.Admins) != 2 {
		t.Fatalf("admins: %+v", s.Admins)
	}
	if a := s.Admins["1/1"]; a.Login != "admin" || a.Via[0] != "role administrator" {
		t.Errorf("admin: %+v", a)
	}
	if a := s.Admins["1/4"]; a.Login != "sneaky" || a.Via[0] != "capability install_plugins" {
		t.Errorf("direct capability: %+v", a)
	}
	if _, ok := s.Roles["1/shop_manager"]; ok {
		t.Error("shop_manager must not count as administrator-level")
	}
}

func TestDiff(t *testing.T) {
	approved := Compute(singleSite())

	raw := singleSite()
	raw.Caps = append(raw.Caps, CapRow{User: 6, Blog: 1, Caps: map[string]any{"administrator": "1"}})
	raw.Users[6] = User{"wpadmin2", "evil@example.org"}
	raw.Users[1] = User{"admin", "attacker@example.org"}                             // email changed
	raw.Caps[3] = CapRow{User: 4, Blog: 1, Caps: map[string]any{"subscriber": true}} // demoted
	raw.Roles[1]["editor"]["manage_options"] = true                                  // role gained permissions
	current := Compute(raw)

	changes := Diff(approved, current)
	var msgs []string
	for _, c := range changes {
		msgs = append(msgs, c.Severity.String()+": "+c.Message)
	}
	all := strings.Join(msgs, "\n")
	for _, want := range []string{
		`high: new administrator "wpadmin2" <evil@example.org> (role administrator)`,
		`high: email of administrator "admin" changed from admin@example.com to attacker@example.org`,
		`high: role "editor" has administrator-level permissions now: manage_options`,
		`high: new administrator "ed" <ed@example.com> (role editor)`,
		`medium: administrator removed or demoted: "sneaky" <x@example.net>`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if len(changes) != 5 || changes[0].Severity != findings.High || changes[len(changes)-1].Severity != findings.Medium {
		t.Errorf("changes:\n%s", all)
	}
	if d := Diff(current, current); len(d) != 0 {
		t.Errorf("no change expected: %+v", d)
	}
}

func TestMultisite(t *testing.T) {
	raw := &Raw{
		Multisite: true,
		Blogs:     []Blog{{ID: 1, Name: "example.com/", Prefix: "wp_"}, {ID: 3, Name: "example.com/shop/", Prefix: "wp_3_"}},
		Roles:     map[int64]map[string]map[string]bool{1: defaultRoles(), 3: defaultRoles()},
		Caps: []CapRow{
			{User: 1, Blog: 1, Caps: map[string]any{"administrator": true}},
			{User: 2, Blog: 3, Caps: map[string]any{"administrator": true}},
		},
		Users:       map[int64]User{1: {"network", "n@example.com"}, 2: {"shopadmin", "s@example.com"}},
		SuperAdmins: []int64{1},
	}
	approved := Compute(raw)
	if len(approved.Admins) != 3 || approved.Admins["network/1"].Via[0] != "network super admin" {
		t.Fatalf("admins: %+v", approved.Admins)
	}
	raw.SuperAdmins = []int64{1, 2}
	raw.Caps = raw.Caps[:1]
	d := Diff(approved, Compute(raw))
	all := ""
	for _, c := range d {
		all += c.Message + "\n"
	}
	if !strings.Contains(all, `new network super admin "shopadmin"`) ||
		!strings.Contains(all, `administrator removed or demoted: "shopadmin" <s@example.com> on site 3 (example.com/shop/)`) {
		t.Errorf("multisite changes:\n%s", all)
	}
}

func TestKey(t *testing.T) {
	for in, want := range map[string]string{
		"/home/a/webapps/shop/releases/41":     "/home/a/webapps/shop/current",
		"/home/a/webapps/shop/releases/41/web": "/home/a/webapps/shop/current/web",
		"/home/a/webapps/blog":                 "/home/a/webapps/blog",
	} {
		if got := keyOf(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestAppPasswords(t *testing.T) {
	raw := singleSite()
	raw.AppPasswordsRead = true
	raw.AppPasswords = map[int64][]AppPassword{1: {{UUID: "a", Name: "MainWP"}}, 2: {{UUID: "e", Name: "editor app"}}}
	approved := Compute(raw)
	if len(approved.AppPasswords) != 1 {
		t.Fatalf("only administrators' application passwords are kept: %+v", approved.AppPasswords)
	}
	raw.AppPasswords[1] = append(raw.AppPasswords[1], AppPassword{UUID: "b", Name: "wp-sync"})
	got := Diff(approved, Compute(raw))
	if len(got) != 1 || got[0].Severity != findings.High || !strings.Contains(got[0].Message, `new application password "wp-sync" for administrator "admin"`) {
		t.Errorf("changes: %+v", got)
	}
	// References recorded before the check know nothing of them.
	old := approved
	old.AppPasswordsKnown, old.AppPasswords = false, nil
	if got := Diff(old, Compute(raw)); len(got) != 0 {
		t.Errorf("an old reference must not report existing passwords: %+v", got)
	}
}
