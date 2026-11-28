// Package phpver compares version strings the way PHP's version_compare
// does, which is how WordPress, plugins and vulnerability feeds compare
// them: "5.3.1" < "5.3.10", "1.0RC1" < "1.0" < "1.0.1", "1.0" < "1.0.0".
package phpver

import (
	"strconv"
	"strings"
)

// canonical follows php_canonicalize_version: "-", "_" and "+" become
// dots, a dot separates digits from anything else, and other characters
// that are not letters or digits become dots too.
func canonical(v string) string {
	if v == "" {
		return ""
	}
	out := []byte{v[0]}
	lp := v[0] // previous input character
	for i := 1; i < len(v); i++ {
		c := v[i]
		lq := out[len(out)-1] // previous output character
		switch {
		case c == '-' || c == '_' || c == '+':
			if lq != '.' {
				out = append(out, '.')
			}
		case (notDigit(lp) && isDigit(c)) || (isDigit(lp) && notDigit(c)):
			if lq != '.' {
				out = append(out, '.')
			}
			out = append(out, c)
		case !isDigit(c) && !isAlpha(c):
			if lq != '.' {
				out = append(out, '.')
			}
		default:
			out = append(out, c)
		}
		lp = c
	}
	return string(out)
}

func notDigit(c byte) bool { return !isDigit(c) && c != '.' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// specialForms orders the words PHP knows; "#" stands for a number. Any
// other word ranks below all of them.
var specialForms = []struct {
	name  string
	order int
}{
	{"dev", 0}, {"alpha", 1}, {"a", 1}, {"beta", 2}, {"b", 2},
	{"RC", 3}, {"rc", 3}, {"#", 4}, {"pl", 5}, {"p", 5},
}

func formOrder(s string) int {
	for _, f := range specialForms {
		// PHP compares with strncmp on the length of the known name.
		if strings.HasPrefix(s, f.name) {
			return f.order
		}
	}
	return -6
}

func compareForms(a, b string) int {
	return sign(formOrder(a) - formOrder(b))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isNumber(s string) bool {
	return s != "" && isDigit(s[0])
}

// Compare returns -1, 0 or 1 as a is lower than, equal to or higher than b.
func Compare(a, b string) int {
	pa, pb := split(canonical(a)), split(canonical(b))
	for i := 0; i < len(pa) || i < len(pb); i++ {
		switch {
		case i >= len(pa):
			// a ran out: a longer b is higher if it goes on with a number,
			// lower if with a word ("1.0" > "1.0rc1").
			if isNumber(pb[i]) {
				return -1
			}
			return compareForms("#", pb[i])
		case i >= len(pb):
			if isNumber(pa[i]) {
				return 1
			}
			return compareForms(pa[i], "#")
		}
		x, y := pa[i], pb[i]
		var c int
		switch {
		case isNumber(x) && isNumber(y):
			c = compareNumbers(x, y)
		case !isNumber(x) && !isNumber(y):
			c = compareForms(x, y)
		case isNumber(x):
			c = compareForms("#", y)
		default:
			c = compareForms(x, "#")
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

func split(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ".") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func compareNumbers(x, y string) int {
	a, errA := strconv.ParseUint(x, 10, 64)
	b, errB := strconv.ParseUint(y, 10, 64)
	if errA != nil || errB != nil {
		// Too long for a number: compare by length, then as text.
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		if len(x) != len(y) {
			return sign(len(x) - len(y))
		}
		return sign(strings.Compare(x, y))
	}
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
