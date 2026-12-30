package classify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestSabotageListLoads(t *testing.T) {
	list := SabotageList()
	require.NotEmpty(t, list)
	for _, s := range list {
		require.NotEmpty(t, s.What, s.Advisory)
		require.NotEmpty(t, s.LastGood, s.Advisory)
	}
}

func TestSabotagedReleaseIsCompromisedWithoutRotation(t *testing.T) {
	c := &Classifier{}
	class, err := c.Classify(models.CveMatch{CVEID: "GHSA-5w9c-rv96-fr7g", OSVID: "GHSA-5w9c-rv96-fr7g", GHSAID: "GHSA-5w9c-rv96-fr7g"})
	require.NoError(t, err)
	require.True(t, class.Signals.Malicious)
	require.True(t, class.Signals.Sabotage)
	require.Equal(t, models.PriorityP0, class.Priority)
	require.Equal(t, models.ConfidenceHigh, class.Band)
	require.Contains(t, class.Evidence[0].Claim, "Deliberate sabotage")

	// The DoS advisory for the same colors releases is not on the list.
	class, err = c.Classify(models.CveMatch{CVEID: "CVE-2021-23567", GHSAID: "GHSA-gh88-3pxp-6fm8"})
	require.NoError(t, err)
	require.False(t, class.Signals.Malicious)
}

// A curated entry must list exactly the versions its advisory names, checked
// against the real OSV record kept for the regression lockfile.
func TestSabotageVersionsMatchAdvisory(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "compromised-23", "osv", "GHSA-5rqg-jm4f-cqx7.json"))
	require.NoError(t, err)
	var rec struct {
		Affected []struct {
			Versions []string `json:"versions"`
			Ranges   []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	require.NoError(t, json.Unmarshal(data, &rec))
	var named []string
	for _, a := range rec.Affected {
		named = append(named, a.Versions...)
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				for _, k := range []string{"introduced", "last_affected"} {
					if v := ev[k]; v != "" && v != "0" {
						named = append(named, v)
					}
				}
			}
		}
	}
	s, ok := sabotageByID["GHSA-5RQG-JM4F-CQX7"]
	require.True(t, ok)
	got := append([]string(nil), s.Versions...)
	sort.Strings(got)
	sort.Strings(named)
	require.Equal(t, named, got)
}
