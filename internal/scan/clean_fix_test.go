package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/stretchr/testify/require"
)

// The recommended version must not carry another known advisory. fastify
// 5.3.2 fixes one flaw and has another, fixed in 5.8.5. The malware record
// shows that a malicious release is never recommended either.
func TestRecommendedFixIsClean(t *testing.T) {
	osv := t.TempDir()
	record := func(id, pkg, introduced, fixed string) {
		events := `{"introduced":"` + introduced + `"}`
		if fixed != "" {
			events += `,{"fixed":"` + fixed + `"}`
		}
		body := `{"id":"` + id + `","affected":[{"package":{"ecosystem":"npm","name":"` + pkg + `"},"ranges":[{"type":"SEMVER","events":[` + events + `]}]}]}`
		require.NoError(t, os.WriteFile(filepath.Join(osv, id+".json"), []byte(body), 0o644))
	}
	record("GHSA-aaaa-aaaa-aaa1", "fastify", "5.0.0", "5.3.2")
	record("GHSA-aaaa-aaaa-aaa2", "fastify", "5.3.2", "5.8.5")
	record("GHSA-bbbb-bbbb-bbb1", "poisoned", "0", "1.0.1")
	record("GHSA-bbbb-bbbb-bbb2", "poisoned", "0", "1.0.2")
	require.NoError(t, os.WriteFile(filepath.Join(osv, "MAL-1.json"),
		[]byte(`{"id":"MAL-2026-1","affected":[{"package":{"ecosystem":"npm","name":"poisoned"},"versions":["1.0.2"]}]}`), 0o644))

	_, root := writeCase(t, "deps: fastify@5.0.0 poisoned@1.0.0\n-- index.js --\nrequire('fastify')\n")
	result, _, err := (&scan.Runner{Store: storeFromOSV(t, osv)}).Run(context.Background(), scan.Options{
		Path: root, Offline: true, Format: "json", Quiet: true, SkipEmit: true,
	})
	require.NoError(t, err)
	require.Len(t, result.Findings, 3)
	for _, f := range result.Findings {
		r := f.Remediation
		require.NotNil(t, r.FixAdvisories)
		if f.Component.Name == "fastify" {
			require.Equal(t, "5.8.5", r.FixVersion)
			require.Equal(t, "5.3.2", r.MinimalFixVersion)
			require.Zero(t, *r.FixAdvisories)
			require.Contains(t, r.UpgradeLine("fastify"), "5.3.2 clears this advisory but has others")
			continue
		}
		// 1.0.1 has the second advisory and 1.0.2 is malicious: nothing is clean.
		require.Empty(t, r.MinimalFixVersion)
		require.Equal(t, 1, *r.FixAdvisories)
		require.Contains(t, r.UpgradeLine("poisoned"), "1 other advisory still affects it, no clean version known")
	}
}
