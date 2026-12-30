package verdict_test

import (
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/verdict"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

var lodash = models.Component{Name: "lodash", Version: "4.17.19", Scope: models.ScopeProd}

func reached() *models.Reachability {
	return &models.Reachability{
		Status: models.ReachReachable, Tier: models.TierFunction,
		Reason: "App code calls lodash.template.",
		CallPaths: []models.CallPath{{Steps: []models.CallStep{
			{File: "app/report.js", Line: 88, Symbol: "_.template()"},
			{Symbol: "lodash.template"},
		}}},
	}
}

func notReached() *models.Reachability {
	return &models.Reachability{
		Status: models.ReachNotReached, Tier: models.TierFunction,
		Reason: "App code imports jquery but never calls html, append or before.",
	}
}

func potentially() *models.Reachability {
	return &models.Reachability{
		Status: models.ReachPotentiallyReachable, Tier: models.TierLoaded,
		Reason: "No curated vulnerable-symbol data for this advisory.",
	}
}

func class(s models.Signals) models.Classification {
	return models.Classification{Signals: s, Band: models.ConfidenceHigh}
}

func TestFixNowNeedsReachableAndWeaponized(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{EPSS: 0.71, PoCPresent: true}), reached())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "app/report.js:88 → lodash.template")
	require.Contains(t, reason, "public PoC, EPSS 0.71")
}

func TestEachWeaponizationSignalCounts(t *testing.T) {
	for name, s := range map[string]models.Signals{
		"kev":        {KEV: true},
		"metasploit": {Metasploit: true},
		"nuclei":     {Nuclei: true},
		"exploitdb":  {ExploitDB: true},
		"poc":        {PoCPresent: true},
		"epss":       {EPSS: verdict.EPSSThreshold},
	} {
		v, _ := verdict.Compute(lodash, models.CveMatch{}, class(s), reached())
		require.Equal(t, models.VerdictFixNow, v, name)
	}
}

func TestReviewWhenReachableWithoutExploitSignal(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{EPSS: 0.03}), reached())
	require.Equal(t, models.VerdictReview, v)
	require.Contains(t, reason, "EPSS 0.03, below 0.10")
	require.False(t, v.IsAction())
}

func TestSuppressedWhenNotReachedEvenIfKEV(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{KEV: true, EPSS: 0.9}), notReached())
	require.Equal(t, models.VerdictSuppressed, v)
	require.Contains(t, reason, "app code imports jquery but never calls")
	require.Contains(t, reason, "vulnerable_code_not_in_execute_path")
}

func TestPotentiallyReachableIsNeverSuppressed(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{KEV: true}), potentially())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "Potentially reachable (no curated vulnerable-symbol data")

	v, _ = verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{}), potentially())
	require.Equal(t, models.VerdictReview, v)
}

func TestNilReachabilityCountsAsPotentiallyReachable(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{PoCVerified: true}), nil)
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "not analyzed")

	v, _ = verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{}), nil)
	require.Equal(t, models.VerdictReview, v)
}

func TestLowConfidenceAppendsCaveat(t *testing.T) {
	c := class(models.Signals{PoCPresent: true})
	c.Band = models.ConfidenceLow
	v, reason := verdict.Compute(lodash, models.CveMatch{}, c, reached())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "low confidence")
}

func TestDevScopeDoesNotChangeVerdict(t *testing.T) {
	dev := lodash
	dev.Scope = models.ScopeDev
	v, _ := verdict.Compute(dev, models.CveMatch{}, class(models.Signals{KEV: true}), reached())
	require.Equal(t, models.VerdictFixNow, v)
}

func TestComputeAdvisoryNeverShipsKEV(t *testing.T) {
	v, _ := verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP0, Band: models.ConfidenceHigh})
	require.Equal(t, models.VerdictPatchNow, v)
	v, _ = verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP1, Band: models.ConfidenceHigh})
	require.Equal(t, models.VerdictPatchNow, v)
	v, _ = verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP2, Band: models.ConfidenceHigh})
	require.Equal(t, models.VerdictPatchSoon, v)
	v, _ = verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP3, Band: models.ConfidenceHigh})
	require.Equal(t, models.VerdictWatch, v)
	v, _ = verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP4, Band: models.ConfidenceHigh})
	require.Equal(t, models.VerdictWatch, v)
}

func TestParseFailOn(t *testing.T) {
	fail, err := verdict.ParseFailOn("")
	require.NoError(t, err)
	require.Equal(t, map[models.Verdict]bool{models.VerdictFixNow: true}, fail)

	fail, err = verdict.ParseFailOn("FIX NOW, review")
	require.NoError(t, err)
	require.True(t, fail[models.VerdictFixNow])
	require.True(t, fail[models.VerdictReview])
	require.False(t, fail[models.VerdictSuppressed])

	fail, err = verdict.ParseFailOn("none")
	require.NoError(t, err)
	require.Empty(t, fail)

	_, err = verdict.ParseFailOn("p0,p1")
	require.ErrorContains(t, err, `unknown verdict "p0"`)
}

func TestShouldFailCIUsesVerdict(t *testing.T) {
	fail, _ := verdict.ParseFailOn("fix-now")
	require.True(t, verdict.ShouldFailCI(models.Finding{Verdict: models.VerdictFixNow}, fail))
	require.False(t, verdict.ShouldFailCI(models.Finding{Verdict: models.VerdictReview}, fail))
	require.False(t, verdict.ShouldFailCI(models.Finding{Verdict: models.VerdictSuppressed}, fail))
}

func TestReceiptsLeadWithReachability(t *testing.T) {
	recs := verdict.BuildReceipts(lodash, models.CveMatch{}, class(models.Signals{EPSS: 0.71}), reached())
	require.Equal(t, models.ReceiptReachability, recs[0].Kind)
	require.Equal(t, "Reachable: app/report.js:88 → lodash.template", recs[0].Claim)

	recs = verdict.BuildReceipts(lodash, models.CveMatch{}, class(models.Signals{}), notReached())
	require.Equal(t, "Not reached: app code imports jquery but never calls html, append or before.", recs[0].Claim)
}

func malCVE() models.CveMatch {
	return models.CveMatch{CVEID: "MAL-2026-1234", OSVID: "MAL-2026-1234", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}}
}

// A compromised version is FIX NOW whatever reachability or exploit evidence
// says: "the vulnerable function is never called" does not bound malware.
func TestCompromisedVersionIsAlwaysFixNow(t *testing.T) {
	for name, reach := range map[string]*models.Reachability{
		"not reached": notReached(),
		"potentially": potentially(),
		"reached":     reached(),
		"no analysis": nil,
	} {
		v, reason := verdict.Compute(lodash, malCVE(), class(models.Signals{}), reach)
		require.Equal(t, models.VerdictFixNow, v, name)
		require.Contains(t, reason, "Compromised version")
		require.Contains(t, reason, "MAL-2026-1234")
		require.Contains(t, reason, verdict.CompromisedAction)
	}
	// The signal alone (set by the classifier from a CWE-506 record) is enough.
	v, _ := verdict.Compute(lodash, models.CveMatch{CVEID: "GHSA-x"}, class(models.Signals{Malicious: true}), notReached())
	require.Equal(t, models.VerdictFixNow, v)
}

func TestComputeAdvisoryCompromised(t *testing.T) {
	v, reason := verdict.ComputeAdvisory(models.Classification{Priority: models.PriorityP0, Signals: models.Signals{Malicious: true}})
	require.Equal(t, models.VerdictPatchNow, v)
	require.Contains(t, reason, "malicious code")
}

func TestCompromisedReceiptReplacesReachability(t *testing.T) {
	recs := verdict.BuildReceipts(lodash, malCVE(), class(models.Signals{Malicious: true}), notReached())
	require.Equal(t, models.ReceiptCompromised, recs[0].Kind)
	for _, r := range recs {
		require.NotEqual(t, models.ReceiptReachability, r.Kind)
	}
}

func TestSabotagedReleaseSkipsSecretRotation(t *testing.T) {
	colors := models.Component{Name: "colors", Version: "1.4.1"}
	cve := models.CveMatch{CVEID: "GHSA-5rqg-jm4f-cqx7", OSVID: "GHSA-5rqg-jm4f-cqx7"}
	c := models.Classification{Signals: models.Signals{Malicious: true, Sabotage: true}, Band: models.ConfidenceHigh,
		Evidence: []models.Citation{{Claim: "Deliberate sabotage: infinite loop", URL: "https://example.test"}}}
	v, reason := verdict.Compute(colors, cve, c, notReached())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "Sabotaged release")
	require.NotContains(t, reason, "rotate secrets")
	recs := verdict.BuildReceipts(colors, cve, c, notReached())
	require.Contains(t, recs[0].Claim, verdict.SabotageAction)
	require.NotContains(t, recs[0].Claim, "rotate secrets")
}

func devOnly() *models.Reachability {
	return &models.Reachability{
		Status: models.ReachNotInProduction, Tier: models.TierLoaded,
		Reason: "npm's lockfile marks vite@5.4.0 as a development dependency, so a production install (npm ci --omit=dev) leaves it out; it still runs on developer and CI machines.",
	}
}

func TestDevOnlyWithoutExploitSignalIsSuppressed(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{EPSS: 0.02}), devOnly())
	require.Equal(t, models.VerdictSuppressed, v)
	require.Contains(t, reason, "Not in production")
	require.Contains(t, reason, "component_not_present")
}

// A weaponized dev-only package runs on developer and CI machines, which hold
// credentials: it stays FIX NOW (the vite dev-server KEV case).
func TestDevOnlyWeaponizedStaysFixNow(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{KEV: true, EPSS: 0.59}), devOnly())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "Development dependency only")
	require.Contains(t, reason, "KEV")
}

func TestDevOnlyCompromisedStaysFixNow(t *testing.T) {
	v, _ := verdict.Compute(lodash, models.CveMatch{OSVID: "MAL-2025-1"}, class(models.Signals{Malicious: true}), devOnly())
	require.Equal(t, models.VerdictFixNow, v)
}

func notLoadedReach() *models.Reachability {
	return &models.Reachability{
		Status: models.ReachNotReached, Tier: models.TierLoaded,
		Reason: "Not loaded: the project declares request@2.88.0, but no file imports it.",
	}
}

func TestNotLoadedWithoutExploitSignalIsSuppressed(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{EPSS: 0.01}), notLoadedReach())
	require.Equal(t, models.VerdictSuppressed, v)
	require.Contains(t, reason, "not loaded")
}

// Not loaded depends on seeing every loader; a weaponized package stays open.
func TestNotLoadedWeaponizedStaysFixNow(t *testing.T) {
	v, reason := verdict.Compute(lodash, models.CveMatch{}, class(models.Signals{KEV: true}), notLoadedReach())
	require.Equal(t, models.VerdictFixNow, v)
	require.Contains(t, reason, "remove the unused dependency")
}

func TestConditionVerdicts(t *testing.T) {
	cond := func(base *models.Reachability, s models.ConditionStatus) *models.Reachability {
		r := *base
		r.Condition = &models.AdvisoryCondition{ID: "x", Text: "the server is exposed", Status: s, Detail: "detail", File: "start.sh", Line: 3, Source: "https://example.com"}
		return &r
	}
	dev := &models.Reachability{Status: models.ReachNotInProduction, Tier: models.TierLoaded, Reason: "dev."}
	hot, cold := models.Signals{KEV: true}, models.Signals{}
	for _, tc := range []struct {
		name string
		s    models.Signals
		r    *models.Reachability
		cve  models.CveMatch
		want models.Verdict
	}{
		{"dev-only, not met", hot, cond(dev, models.ConditionNotMet), models.CveMatch{}, models.VerdictReview},
		{"dev-only, met", hot, cond(dev, models.ConditionMet), models.CveMatch{}, models.VerdictFixNow},
		{"dev-only, unknown", hot, cond(dev, models.ConditionUnknown), models.CveMatch{}, models.VerdictFixNow},
		{"reachable, not met", hot, cond(reached(), models.ConditionNotMet), models.CveMatch{}, models.VerdictReview},
		{"not weaponized stays suppressed", cold, cond(dev, models.ConditionNotMet), models.CveMatch{}, models.VerdictSuppressed},
		{"proven unreached stays suppressed", hot, cond(notReached(), models.ConditionNotMet), models.CveMatch{}, models.VerdictSuppressed},
		{"compromised always wins", models.Signals{Malicious: true}, cond(dev, models.ConditionNotMet), models.CveMatch{}, models.VerdictFixNow},
	} {
		v, reason := verdict.Compute(lodash, tc.cve, class(tc.s), tc.r)
		if v != tc.want {
			t.Errorf("%s: got %s, want %s (%s)", tc.name, v, tc.want, reason)
		}
		if tc.name == "dev-only, met" && !strings.Contains(reason, "start.sh:3") {
			t.Errorf("met reason does not cite the evidence: %s", reason)
		}
	}
}
