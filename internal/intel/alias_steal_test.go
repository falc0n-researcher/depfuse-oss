package intel

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

func aliasTarget(t *testing.T, s *Store, alias string) string {
	t.Helper()
	var id string
	if err := s.db.QueryRow(`SELECT vulnerability_id FROM vuln_aliases WHERE alias=?`, alias).Scan(&id); err != nil {
		t.Fatalf("alias %s: %v", alias, err)
	}
	return id
}

// The netmask advisories list both CVE-2021-28918 and CVE-2021-29418 as
// aliases. Syncing aliases from such a match must not move one CVE under the
// other: that detached CVE-2021-28918's Nuclei template and EPSS score and
// turned a FIX NOW finding into REVIEW.
func TestSyncAliasesDoesNotMoveAnotherCVE(t *testing.T) {
	s := newTestStore(t)
	for _, cve := range []string{"CVE-2021-28918", "CVE-2021-29418"} {
		if err := s.UpsertAlias(cve, cve); err != nil {
			t.Fatal(err)
		}
	}
	m := models.CveMatch{
		CVEID: "CVE-2021-29418", OSVID: "GHSA-pch5-whg9-qr2r",
		Aliases: []string{"CVE-2021-28918", "CVE-2021-29418", "GHSA-4c7m-wxvm-r7gc"},
	}
	if err := SyncAliasesFromMatches(s, []models.CveMatch{m}); err != nil {
		t.Fatal(err)
	}
	if got := aliasTarget(t, s, "CVE-2021-28918"); got != VulnID("CVE-2021-28918") {
		t.Fatalf("CVE-2021-28918 now points at %s", got)
	}
	// A GHSA id is still linked to the match's CVE.
	if got := aliasTarget(t, s, "GHSA-pch5-whg9-qr2r"); got != VulnID("CVE-2021-29418") {
		t.Fatalf("GHSA-pch5-whg9-qr2r points at %s", got)
	}
}

// A GHSA first recorded on its own must still move to its CVE once known.
func TestUpsertAliasStillLinksGHSAToCVE(t *testing.T) {
	s := newTestStore(t)
	if err := s.UpsertAlias("GHSA-35jh-r3h4-6jhm", "GHSA-35jh-r3h4-6jhm"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAlias("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"); err != nil {
		t.Fatal(err)
	}
	if got := aliasTarget(t, s, "GHSA-35jh-r3h4-6jhm"); got != VulnID("CVE-2021-23337") {
		t.Fatalf("GHSA points at %s, want the CVE", got)
	}
}

// Databases written before the fix are repaired when opened.
func TestOpenRepairsMovedCVEAlias(t *testing.T) {
	s := newTestStore(t)
	for _, cve := range []string{"CVE-2021-28918", "CVE-2021-29418"} {
		if err := s.UpsertAlias(cve, cve); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`UPDATE vuln_aliases SET vulnerability_id=? WHERE alias='CVE-2021-28918'`, VulnID("CVE-2021-29418")); err != nil {
		t.Fatal(err)
	}
	if err := s.RepairCVEAliases(); err != nil {
		t.Fatal(err)
	}
	if got := aliasTarget(t, s, "CVE-2021-28918"); got != VulnID("CVE-2021-28918") {
		t.Fatalf("not repaired: CVE-2021-28918 points at %s", got)
	}
}
