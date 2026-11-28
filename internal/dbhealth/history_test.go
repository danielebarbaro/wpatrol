package dbhealth

import (
	"testing"
	"time"
)

// story builds the samples of the days before today from the daily
// growths, starting at start.
func story(today time.Time, start int64, growths ...int64) []Sample {
	var out []Sample
	v := start
	for i, g := range growths {
		v += g
		day := today.AddDate(0, 0, i-len(growths))
		out = append(out, Sample{Day: day.Format("2006-01-02"), Counts: map[string]int64{"users": v}})
	}
	return out
}

func repeat(n int, v int64) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func TestUnusual(t *testing.T) {
	today := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	last := func(s []Sample) int64 { return s[len(s)-1].Counts["users"] }

	blog := story(today, 100, repeat(20, 2)...)
	if g, ok := Unusual(blog, "users", last(blog)+300, 50, today); !ok || g.Usual != 2 || g.Baseline != 140 {
		t.Errorf("blog with 300 new users: %v %+v", ok, g)
	}
	if _, ok := Unusual(blog, "users", last(blog)+40, 50, today); ok {
		t.Error("below the minimum")
	}

	// A shop: about 30 customers a day, 300 on a sales day last month.
	shop := story(today, 5000, append(append(repeat(10, 30), 300), repeat(15, 35)...)...)
	if _, ok := Unusual(shop, "users", last(shop)+400, 50, today); ok {
		t.Error("shop: a day like the last sales day")
	}
	if _, ok := Unusual(shop, "users", last(shop)+3000, 50, today); !ok {
		t.Error("shop: mass registrations")
	}

	// An import yesterday is part of the usual from today on.
	imported := story(today, 200, append(repeat(10, 3), 5000)...)
	if _, ok := Unusual(imported, "users", last(imported)+3, 50, today); ok {
		t.Error("the day after an import")
	}

	// Still learning.
	young := story(today, 10, repeat(5, 1)...)
	if _, ok := Unusual(young, "users", last(young)+1000, 50, today); ok {
		t.Error("five days of history")
	}

	// Four days without scans: the growth is spread over them.
	gap := story(today.AddDate(0, 0, -3), 100, repeat(10, 10)...)
	if _, ok := Unusual(gap, "users", last(gap)+180, 50, today); ok {
		t.Error("180 in four days is 45 a day")
	}
	if _, ok := Unusual(gap, "users", last(gap)+400, 50, today); !ok {
		t.Error("400 in four days")
	}

	// A key that was not measured before (a new table) is not judged.
	if _, ok := Unusual(blog, "size/wp_new", 1<<30, 1, today); ok {
		t.Error("new key")
	}
}

func TestRecord(t *testing.T) {
	now := time.Date(2026, 11, 12, 15, 0, 0, 0, time.UTC)
	h := &History{Samples: []Sample{{Day: "2026-08-01"}, {Day: "2026-11-11"}, {Day: "2026-11-12", Counts: map[string]int64{"users": 1}}}}
	h.Record(Sample{Day: "2026-11-12", Counts: map[string]int64{"users": 2}}, now)
	if len(h.Samples) != 2 || h.Samples[0].Day != "2026-11-11" || h.Samples[1].Counts["users"] != 2 {
		t.Errorf("samples: %+v", h.Samples)
	}
	if len(h.Before("2026-11-12")) != 1 {
		t.Error("Before")
	}
}
