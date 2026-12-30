package purl

import "testing"

func TestNPMEncodesScope(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"lodash", "4.17.21"}:     "pkg:npm/lodash@4.17.21",
		{"@babel/core", "7.24.0"}: "pkg:npm/%40babel/core@7.24.0",
	} {
		if got := NPM(in[0], in[1]); got != want {
			t.Errorf("NPM(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}
