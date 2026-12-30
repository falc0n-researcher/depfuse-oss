package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// compromisedProject is an app that pins a malicious keyv release and a lodash
// with a known-exploited CVE. The app never imports keyv.
func compromisedProject(t *testing.T) (string, *intel.Store) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o755)) // stop the ignore-file walk here
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte(`{"name":"app","version":"1.0.0","dependencies":{"keyv":"6.0.0","lodash":"4.17.20"}}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"name":"app","lockfileVersion":3,"packages":{
"":{"name":"app","version":"1.0.0","dependencies":{"keyv":"6.0.0","lodash":"4.17.20"}},
"node_modules/keyv":{"version":"6.0.0"},
"node_modules/lodash":{"version":"4.17.20"}}}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.js"), []byte("const _ = require('lodash');\nconsole.log(_.template('hi <%= name %>')({name: 'x'}));\n"), 0o644))

	store, err := intel.Open(filepath.Join(t.TempDir(), "intel.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	_, err = store.UpsertOSVNPMAdvisories([]intel.NPMAdvisory{
		{Package: "keyv", ID: "MAL-2026-9001", Summary: "Malicious code in keyv (npm)", Versions: []string{"6.0.0"}, Malicious: true},
		{Package: "lodash", ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Summary: "Command Injection in lodash",
			Ranges: []intel.NPMInterval{{Introduced: "0", Fixed: "4.17.21"}}},
	})
	require.NoError(t, err)
	require.NoError(t, store.UpsertArtifact(models.RawArtifact{
		ID: "kev-CVE-2021-23337", CVEID: "CVE-2021-23337", Source: models.SourceKEV,
		TrustClass: models.TrustAuthoritative, Title: "KEV", ObservedAt: time.Now().UTC(),
	}))
	return dir, store
}

func runCompromised(t *testing.T, dir string, store *intel.Store) models.ScanResult {
	t.Helper()
	result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
		Path: dir, Offline: true, Format: "json", Quiet: true, SkipEmit: true,
	})
	require.NoError(t, err)
	return result
}

func findingFor(t *testing.T, r models.ScanResult, pkg string) models.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Component.Name == pkg {
			return f
		}
	}
	t.Fatalf("no active finding for %s; findings=%d suppressed=%d accepted=%d", pkg, len(r.Findings), len(r.Suppressed), len(r.Accepted))
	return models.Finding{}
}

func TestCompromisedVersionLeadsAsFixNow(t *testing.T) {
	dir, store := compromisedProject(t)
	r := runCompromised(t, dir, store)

	keyv := findingFor(t, r, "keyv")
	// Reachability still runs; the override against "not reached" is unit-tested in internal/verdict.
	require.NotNil(t, keyv.Reachability)
	t.Logf("keyv reachability: %s %s", keyv.Reachability.Status, keyv.Reachability.Reason)
	require.Equal(t, models.VerdictFixNow, keyv.Verdict)
	require.True(t, keyv.Classification.Signals.Malicious)
	require.Equal(t, models.PriorityP0, keyv.Classification.Priority)
	require.Contains(t, keyv.VerdictReason, "Compromised version")
	require.Equal(t, models.ReceiptCompromised, keyv.Receipts[0].Kind)
	require.True(t, keyv.Remediation.Compromised)
	require.Contains(t, keyv.Remediation.UpgradeLine("keyv"), "Remove keyv@6.0.0")

	// Ahead of the known-exploited lodash CVE.
	require.Equal(t, "keyv", r.Findings[0].Component.Name)
	require.Equal(t, models.VerdictFixNow, findingFor(t, r, "lodash").Verdict)

	// OpenVEX never calls it not_affected.
	var buf bytes.Buffer
	require.NoError(t, report.RenderOpenVEX(&buf, r, "test"))
	var doc report.VEXDocument
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	found := false
	for _, st := range doc.Statements {
		if st.Vulnerability.Name == "MAL-2026-9001" {
			found = true
			require.Equal(t, report.VEXAffected, st.Status)
			require.Contains(t, st.ActionStatement, "Remove keyv@6.0.0")
		}
	}
	require.True(t, found, "no VEX statement for the compromised version")
}

func TestCompromisedVersionIgnoresIgnoreRulesAndDecisions(t *testing.T) {
	dir, store := compromisedProject(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".depfuseignore"),
		[]byte("findings:\n  - id: MAL-2026-9001\n    reason: not used\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".depfuse"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".depfuse", "decisions.yaml"), []byte(`decisions:
  - cve: MAL-2026-9001
    package: keyv
    decision: accepted-risk
    reason: dev only
    decided_at: 2026-12-01T00:00:00Z
    decided_when_level: P4
    decided_when_evidence_hash: x
`), 0o644))

	r := runCompromised(t, dir, store)
	keyv := findingFor(t, r, "keyv")
	require.Equal(t, models.VerdictFixNow, keyv.Verdict)
	require.False(t, keyv.Suppressed)
	require.False(t, keyv.AcceptedRisk)
	require.Contains(t, keyv.VerdictReason, "ignore rule not applied to a compromised version")
	require.Contains(t, keyv.VerdictReason, "decision not applied to a compromised version")
}
