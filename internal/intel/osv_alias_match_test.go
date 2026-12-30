package intel

import (
	"reflect"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// A GHSA-only match (what OSV querybatch returns) must pick up its CVE from
// the offline npm export, so CVE-keyed EPSS/KEV/exploit signals can join it.
func TestPatchCveMatchUsesOSVNPMAliases(t *testing.T) {
	zipData := buildZip(t, map[string]string{"GHSA-35jh-r3h4-6jhm.json": lodashAdvisory})
	advs, err := ParseOSVNPMZip(zipData)
	if err != nil {
		t.Fatal(err)
	}
	store := newTestStore(t)
	if _, err := store.UpsertOSVNPMAdvisories(advs); err != nil {
		t.Fatal(err)
	}

	m := models.CveMatch{CVEID: "GHSA-35jh-r3h4-6jhm", OSVID: "GHSA-35jh-r3h4-6jhm"}
	if err := PatchCveMatch(store, &m); err != nil {
		t.Fatal(err)
	}
	if m.CVEID != "CVE-2021-23337" {
		t.Fatalf("CVEID = %q, want CVE-2021-23337", m.CVEID)
	}
	if m.GHSAID != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("GHSAID = %q, want the original GHSA id", m.GHSAID)
	}
	want := []string{"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}
	if !reflect.DeepEqual(m.Aliases, want) {
		t.Fatalf("Aliases = %v, want %v", m.Aliases, want)
	}

	// An id the export does not know stays as it was.
	other := models.CveMatch{CVEID: "GHSA-xxxx-xxxx-xxxx", OSVID: "GHSA-xxxx-xxxx-xxxx"}
	if err := PatchCveMatch(store, &other); err != nil {
		t.Fatal(err)
	}
	if other.CVEID != "GHSA-xxxx-xxxx-xxxx" || other.Aliases != nil {
		t.Fatalf("unknown id changed: %+v", other)
	}
}
