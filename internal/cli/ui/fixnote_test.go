package ui

import "testing"

func TestFixNote(t *testing.T) {
	zero, one, two := 0, 1, 2
	for _, tc := range []struct {
		major bool
		left  *int
		want  string
	}{
		{false, nil, ""}, {false, &zero, ""}, {true, &zero, " (major)"},
		{false, &one, " (still has 1 advisory)"}, {true, &two, " (major, still has 2 advisories)"},
	} {
		if got := fixNote(tc.major, tc.left); got != tc.want {
			t.Errorf("fixNote(%v) = %q, want %q", tc.major, got, tc.want)
		}
	}
}
