package main

import "testing"

func TestRunServeRejectsOutOfRangeParticipantIDs(t *testing.T) {
	tests := [][]string{
		{"--id=65537", "--peer-id=2"},
		{"--id=1", "--peer-id=65538"},
		{"--id=0", "--peer-id=2"},
		{"--id=1", "--peer-id=1"},
		{"--id=1", "--peer-id=3"},
	}
	for _, args := range tests {
		if err := runServe(args); err == nil {
			t.Fatalf("runServe accepted invalid participant IDs: %v", args)
		}
	}
}

func TestRunServeRejectsResearchBackends(t *testing.T) {
	for _, id := range []string{"taurus-cmp", "bnb-gg18", "auto", ""} {
		if err := runServe([]string{"--backend=" + id, "--id=1", "--peer-id=2"}); err == nil {
			t.Fatalf("research or unknown backend accepted: %q", id)
		}
	}
}
