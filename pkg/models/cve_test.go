package models_test

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestCveMatchAdvisoryID(t *testing.T) {
	require.Equal(t, "CVE-2024-0001", models.CveMatch{CVEID: "CVE-2024-0001"}.AdvisoryID())
	require.Equal(t, "GHSA-xxxx-yyyy-zzzz", models.CveMatch{GHSAID: "GHSA-xxxx-yyyy-zzzz"}.AdvisoryID())
	require.Equal(t, "GHSA-abcd-efgh-ijkl", models.CveMatch{OSVID: "GHSA-abcd-efgh-ijkl"}.AdvisoryID())
	require.Equal(t, "CVE-2024-0002", models.CveMatch{Aliases: []string{"CVE-2024-0002"}}.AdvisoryID())
	require.Empty(t, models.CveMatch{}.AdvisoryID())
}

func TestMaliciousAdvisory(t *testing.T) {
	cases := []struct {
		id      string
		aliases []string
		cwes    []string
		want    bool
	}{
		{"MAL-2025-1", nil, nil, true},
		{"GHSA-aaaa-bbbb-cccc", []string{"MAL-2025-2"}, nil, true},
		{"GHSA-73qr-pfmq-6rp8", nil, []string{"CWE-506"}, true},
		{"GHSA-8gr3-2gjw-jj7g", nil, []string{"cwe-912"}, true},
		{"GHSA-5rqg-jm4f-cqx7", nil, []string{"CWE-835"}, false},
		{"CVE-2021-23337", []string{"GHSA-35jh-r3h4-6jhm"}, nil, false},
	}
	for _, c := range cases {
		if got := models.MaliciousAdvisory(c.id, "", c.aliases, c.cwes); got != c.want {
			t.Errorf("MaliciousAdvisory(%s, %v, %v) = %v, want %v", c.id, c.aliases, c.cwes, got, c.want)
		}
	}
	if !(models.CveMatch{CVEID: "MAL-2025-1"}).IsMalicious() {
		t.Error("CVEID MAL- should be malicious")
	}
}

func TestFixedVersionsForUsesOnlyThePackagesOwnFixes(t *testing.T) {
	cm := models.CveMatch{
		FixedVersions: []string{"1.2.5", "2.0.3", "9.1.0"},
		AffectedPackages: []models.AffectedPackage{
			{Name: "lib", Ecosystem: "npm", FixedVersion: "1.2.5", FixedVersions: []string{"1.2.5", "2.0.3"}},
			{Name: "lib-cli", Ecosystem: "npm", FixedVersion: "9.1.0", FixedVersions: []string{"9.1.0"}},
			{Name: "lib-legacy", Ecosystem: "npm"},
			{Name: "lib", Ecosystem: "PyPI", FixedVersions: []string{"7.0.0"}},
		},
	}
	require.Equal(t, []string{"1.2.5", "2.0.3"}, cm.FixedVersionsFor("lib"))
	require.Equal(t, []string{"9.1.0"}, cm.FixedVersionsFor("lib-cli"))
	require.Empty(t, cm.FixedVersionsFor("lib-legacy"), "listed without a fix: none, not another package's")
	require.Equal(t, cm.FixedVersions, cm.FixedVersionsFor("unlisted"), "unlisted: the merged list is all there is")

	legacy := models.CveMatch{AffectedPackages: []models.AffectedPackage{{Name: "lib", FixedVersion: "1.2.5"}}}
	require.Equal(t, []string{"1.2.5"}, legacy.FixedVersionsFor("lib"), "cached data from before FixedVersions")
}

func TestOldMalwareAdvisoryByTitle(t *testing.T) {
	require.True(t, models.MaliciousAdvisory("GHSA-4627-w373-375v", "Malicious Package in grunt-radical", nil, nil))
	require.False(t, models.MaliciousAdvisory("GHSA-67hx-6x53-jw92", "Babel vulnerable to arbitrary code execution when compiling specifically crafted malicious code", nil, []string{"CWE-184"}))
}
