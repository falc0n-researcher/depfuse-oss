package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// knownGaps are compromised versions Depfuse does not flag (none today).
// See testdata/compromised-23/README.md.
var knownGaps = map[string]bool{}

// TestGoldenCompromised23 scans the 23-version regression lockfile offline,
// against the real OSV records for those versions: every compromised version
// must be FIX NOW and flagged, and no ordinary CVE may be flagged.
func TestGoldenCompromised23(t *testing.T) {
	fixture := filepath.Join(repoRoot(t), "testdata", "compromised-23")

	store := storeFromOSV(t, filepath.Join(fixture, "osv"))

	result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
		Path: fixture, Offline: true, Format: "json", Quiet: true, SkipEmit: true,
	})
	require.NoError(t, err)

	type state struct {
		fixNow, malicious bool
	}
	got := map[string]*state{}
	for _, f := range result.Findings {
		key := f.Component.Name + "@" + f.Component.Version
		s := got[key]
		if s == nil {
			s = &state{}
			got[key] = s
		}
		if f.Classification.Signals.Malicious {
			s.malicious = true
			if f.Verdict == models.VerdictFixNow {
				s.fixNow = true
			}
		}
	}

	raw, err := os.ReadFile(filepath.Join(fixture, "expected.tsv"))
	require.NoError(t, err)
	rows, compromised := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		require.Len(t, cols, 3, line)
		kind, key := cols[0], cols[1]+"@"+cols[2]
		rows++
		s := got[key]
		require.NotNil(t, s, "%s %s: no finding at all", kind, key)
		switch {
		case kind == "control":
			require.False(t, s.malicious, "control %s flagged as compromised", key)
		case knownGaps[key]:
			require.False(t, s.malicious, "%s is now flagged: remove it from knownGaps and the README", key)
		default:
			compromised++
			require.True(t, s.malicious, "%s %s not flagged as compromised", kind, key)
			require.True(t, s.fixNow, "%s %s compromised but not FIX NOW", kind, key)
		}
	}
	// colors@1.4.1 is caught by the curated sabotage list, not a malware tag.
	for _, f := range result.Findings {
		if f.Component.Name == "colors" && f.CveMatch.OSVID == "GHSA-5rqg-jm4f-cqx7" {
			require.True(t, f.Classification.Signals.Sabotage)
			require.Contains(t, f.VerdictReason, "Sabotaged release")
			require.NotContains(t, f.VerdictReason, "rotate secrets")
		}
	}
	require.Equal(t, 23, rows)
	require.Equal(t, 20, compromised)
	require.Equal(t, compromised, result.Summary.Funnel.Compromised-dupes(result))
}

// dupes counts extra compromised findings on a package that already has one
// (flatmap-stream has three malware advisories), so the funnel count can be
// compared with the number of compromised packages.
func dupes(r models.ScanResult) int {
	seen := map[string]int{}
	for _, f := range r.Findings {
		if f.Classification.Signals.Malicious {
			seen[f.Component.Name+"@"+f.Component.Version]++
		}
	}
	n := 0
	for _, c := range seen {
		n += c - 1
	}
	return n
}
