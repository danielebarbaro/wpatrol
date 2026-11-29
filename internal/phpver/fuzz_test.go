package phpver

import "testing"

// Versions come from the headers of plugins and themes: any text.
func FuzzCompare(f *testing.F) {
	for _, p := range [][2]string{{"1.0.0", "1.0.1"}, {"6.8.3", "6.8"}, {"1.0rc1", "1.0"}, {"2.0-beta", "2.0.0-alpha"}, {"#", "1"}, {"", "."}, {"1..2", "1.-2"}} {
		f.Add(p[0], p[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, ba := Compare(a, b), Compare(b, a)
		if ab != -ba {
			t.Errorf("Compare(%q, %q) = %d but Compare(%q, %q) = %d", a, b, ab, b, a, ba)
		}
		if Compare(a, a) != 0 {
			t.Errorf("Compare(%q, %q) != 0", a, a)
		}
	})
}
