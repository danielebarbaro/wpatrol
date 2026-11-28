package findings

import (
	"encoding/json"
	"testing"
)

func TestSeverityJSONRoundTrip(t *testing.T) {
	data, err := json.Marshal(Finding{Severity: Critical, Message: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var f Finding
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Severity != Critical {
		t.Errorf("severity = %v", f.Severity)
	}
	if _, err := ParseSeverity("nope"); err == nil {
		t.Error("expected an error for an unknown severity")
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		{Severity: Low, Site: "a"},
		{Severity: Critical, Site: "b"},
		{Severity: Critical, Site: "a", Path: "z"},
		{Severity: Critical, Site: "a", Path: "y"},
	}
	Sort(fs)
	if fs[0].Path != "y" || fs[1].Path != "z" || fs[2].Site != "b" || fs[3].Severity != Low {
		t.Errorf("unexpected order: %+v", fs)
	}
}
