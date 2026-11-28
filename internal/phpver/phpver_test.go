package phpver

import "testing"

// Expected results checked against PHP's version_compare.
func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"5.3.1", "5.3.10", -1},
		{"5.3.10", "5.3.9", 1},
		{"1.0", "1.0.0", -1},
		{"1.0", "1.0", 0},
		{"1.0.1", "1.0", 1},
		{"1.0rc1", "1.0", -1},
		{"1.0", "1.0rc1", 1},
		{"1.0RC1", "1.0rc1", 0},
		{"1.0-beta", "1.0-alpha", 1},
		{"1.0b", "1.0a", 1},
		{"1.0-dev", "1.0alpha", -1},
		{"1.0pl1", "1.0", 1},
		{"1.0.0", "1.0pl1", -1},
		{"1.0-beta2", "1.0-beta10", -1},
		{"7.1.4", "7.1.4", 0},
		{"6.2", "6.10", -1},
		{"1_2_3", "1.2.3", 0},
		{"1+2", "1.2", 0},
		{"v2.0", "2.0", -1}, // an unknown word ranks below everything
		{"2.0", "2.0.foo", 1},
		{"", "0", -1},
		{"18446744073709551617", "18446744073709551616", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
