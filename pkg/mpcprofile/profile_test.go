package mpcprofile

import "testing"

func TestProfilesFailClosed(t *testing.T) {
	seen := map[ID]bool{}
	for _, p := range List() {
		if seen[p.ID] || p.Threshold != "2-of-2" || p.Status == "" {
			t.Fatalf("invalid profile: %+v", p)
		}
		seen[p.ID] = true
		if (RequireStandalone(p.ID) == nil) != (p.ID == FROST) {
			t.Fatalf("wrong service gate for %s", p.ID)
		}
	}
	if len(seen) != 3 {
		t.Fatal("expected three implemented profiles")
	}
	for _, id := range []ID{"", "auto", "FROST", "unknown"} {
		if RequireStandalone(id) == nil {
			t.Fatalf("unexpected backend accepted: %q", id)
		}
	}
	p := List()
	p[0].ID = "modified"
	if _, err := Lookup(FROST); err != nil {
		t.Fatal("catalog was mutated")
	}
}
