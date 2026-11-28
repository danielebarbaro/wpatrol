package checks

import (
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/admins"
)

func TestWithoutTwoFactor(t *testing.T) {
	s := admins.Snapshot{Admins: map[string]admins.Admin{
		"1/1": {ID: 1, Login: "admin", Blog: 1}, "network/1": {ID: 1, Login: "admin"}, "1/2": {ID: 2, Login: "editor", Blog: 1},
	}, TwoFactor: map[int64]bool{1: true}, TwoFactorChecked: true}
	msg, ok := withoutTwoFactor(s)
	if !ok || !strings.HasPrefix(msg, `1 of 2 administrator(s) without two-factor authentication: "editor".`) {
		t.Errorf("%v %q", ok, msg)
	}
	s.TwoFactor[2] = true
	if _, ok := withoutTwoFactor(s); ok {
		t.Error("everybody has 2FA")
	}
	s.TwoFactorChecked = false
	s.TwoFactor = nil
	if _, ok := withoutTwoFactor(s); ok {
		t.Error("unknown when it could not be read")
	}
}
