package report_test

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// A compromised version is never counted as "not reached", and the funnel
// still adds up: flagged = reachable + potentiallyReachable + notReached.
func TestFunnelCountsCompromisedVersions(t *testing.T) {
	fs := []models.Finding{
		{Verdict: models.VerdictFixNow, Classification: models.Classification{Signals: models.Signals{Malicious: true}},
			Reachability: &models.Reachability{Status: models.ReachNotReached}},
		{Verdict: models.VerdictSuppressed, Reachability: &models.Reachability{Status: models.ReachNotReached}},
	}
	fn := report.ComputeFunnel(fs)
	require.Equal(t, 1, fn.Compromised)
	require.Equal(t, 1, fn.NotReached)
	require.Equal(t, 1, fn.PotentiallyReachable)
	require.Equal(t, 1, fn.FixNow)
	require.Equal(t, 1, fn.Weaponized)
	require.Equal(t, fn.Flagged, fn.Reachable+fn.PotentiallyReachable+fn.NotReached)
}
