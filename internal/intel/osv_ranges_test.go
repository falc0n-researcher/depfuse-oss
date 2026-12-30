package intel

import (
	"encoding/json"
	"testing"
)

func TestAffectsRangeEdges(t *testing.T) {
	zero := NPMInterval{Introduced: "0", Fixed: "1.0.0"}
	for _, tc := range []struct {
		name    string
		iv      NPMInterval
		version string
		want    bool
	}{
		{"0 covers 0.0.0 prereleases", zero, "0.0.0-experimental-1", true},
		{"0 covers 0.0.0", zero, "0.0.0", true},
		{"fixed is not affected", zero, "1.0.0", false},
		// GHSA-4627-w373-375v: introduced 0.0.14, fixed 0.0.13.
		{"fix below introduced is ignored", NPMInterval{Introduced: "0.0.14", Fixed: "0.0.13"}, "0.0.14", true},
		{"below introduced", NPMInterval{Introduced: "0.0.14", Fixed: "0.0.13"}, "0.0.12", false},
		// GHSA-4vv7-w5fq-6r65: a Python-style bound.
		{"non-semver bound", NPMInterval{Introduced: "0.6.0rc1", Fixed: "1.0.0"}, "0.9.0", true},
		{"before a non-semver bound", NPMInterval{Introduced: "0.6.0rc1", Fixed: "1.0.0"}, "0.5.0", false},
	} {
		if got := (NPMAdvisory{Ranges: []NPMInterval{tc.iv}}).affects(tc.version); got != tc.want {
			t.Errorf("%s: affects(%s) = %v, want %v", tc.name, tc.version, got, tc.want)
		}
	}
}

func TestListedVersionOutsideRangesIsKept(t *testing.T) {
	var rec osvExportRecord
	if err := json.Unmarshal([]byte(`{"id":"GHSA-x","affected":[{"package":{"ecosystem":"npm","name":"p"},
		"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}],"versions":["1.1.0","3.0.0"]}]}`), &rec); err != nil {
		t.Fatal(err)
	}
	a := advisoriesFromRecord(rec)[0]
	if len(a.Versions) != 1 || a.Versions[0] != "3.0.0" {
		t.Errorf("kept versions = %v, want only the one no range covers", a.Versions)
	}
	if !a.affects("3.0.0") || !a.affects("1.1.0") || a.affects("2.0.0") {
		t.Error("ranges and listed versions are not both used")
	}
}

func TestOpenRangeEndsAtNextReleaseLine(t *testing.T) {
	parse := func(affected string) NPMAdvisory {
		var rec osvExportRecord
		if err := json.Unmarshal([]byte(`{"id":"GHSA-x","affected":[`+affected+`]}`), &rec); err != nil {
			t.Fatal(err)
		}
		return advisoriesFromRecord(rec)[0]
	}
	v3 := `{"package":{"ecosystem":"npm","name":"nuxt"},"ranges":[{"type":"SEMVER","events":[{"introduced":"3.0.0"}]}],
		"database_specific":{"last_known_affected_version_range":"< 4.0.0"}}`
	v4 := `{"package":{"ecosystem":"npm","name":"nuxt"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.6.2"}]}]}`

	both := parse(v4 + "," + v3)
	for v, want := range map[string]bool{"3.9.0": true, "4.6.1": true, "4.6.2": false, "5.0.0": false} {
		if got := both.affects(v); got != want {
			t.Errorf("two release lines: affects(%s) = %v, want %v", v, got, want)
		}
	}
	if f := both.fixes(); len(f) != 1 || f[0] != "4.6.2" {
		t.Errorf("fixes = %v: the end of the open range is not a fix", f)
	}
	// Nothing is said about 4.x here, so it stays reported.
	if !parse(v3).affects("4.1.0") {
		t.Error("a lone open range was closed")
	}
}
