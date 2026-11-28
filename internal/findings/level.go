package findings

import (
	"fmt"
	"strconv"
	"strings"
)

// Category says what a finding is about, from the most to the least
// urgent.
type Category string

const (
	// Compromise: signs that the site was already attacked.
	Compromise Category = "compromise"
	// Exposure: what an attacker can use now.
	Exposure Category = "exposure"
	// Hygiene: what makes an attack easier.
	Hygiene Category = "hygiene"
	// Maintenance: the health of the site.
	Maintenance Category = "maintenance"
)

// Levels are what is shown and notified, like the levels of PHPStan: each
// adds to the one before, MaxLevel shows everything.
const (
	MinLevel     = 1
	MaxLevel     = 5
	DefaultLevel = 3
)

// never is above every severity.
const never = Critical + 1

// levelFloors gives, for each level, the lowest severity shown of each
// category.
var levelFloors = map[int]map[Category]Severity{
	1: {Compromise: High, Exposure: never, Hygiene: never, Maintenance: never},
	2: {Compromise: Medium, Exposure: High, Hygiene: never, Maintenance: never},
	3: {Compromise: Medium, Exposure: Medium, Hygiene: never, Maintenance: never},
	4: {Compromise: Low, Exposure: Low, Hygiene: Medium, Maintenance: never},
	5: {Compromise: Info, Exposure: Info, Hygiene: Info, Maintenance: Info},
}

// AtLevel tells whether a finding is shown at a level. A finding without a
// category counts as a compromise: better shown than hidden.
func (f Finding) AtLevel(level int) bool {
	floors, ok := levelFloors[level]
	if !ok {
		return true
	}
	min, ok := floors[f.Category]
	if !ok {
		min = floors[Compromise]
	}
	return f.Severity >= min
}

// ParseLevel reads a level: 1 to 5, or "max".
func ParseLevel(s string) (int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "max" {
		return MaxLevel, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < MinLevel || n > MaxLevel {
		return 0, fmt.Errorf("level %q is not one of 1 to %d, or max", s, MaxLevel)
	}
	return n, nil
}
