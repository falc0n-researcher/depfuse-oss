package report

import (
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

func TestReviewTableShowsUnmetCondition(t *testing.T) {
	f := models.Finding{
		Component:      models.Component{Name: "vite", Version: "7.3.1"},
		CveMatch:       models.CveMatch{CVEID: "CVE-2026-140097"},
		Classification: models.Classification{Signals: models.Signals{KEV: true}},
		Verdict:        models.VerdictReview,
		Reachability: &models.Reachability{Status: models.ReachNotInProduction, Condition: &models.AdvisoryCondition{
			Text: "the server is exposed", Status: models.ConditionNotMet, Detail: "no flag found",
		}},
	}
	fn := ComputeFunnel([]models.Finding{f})
	if fn.ConditionNotMet != 1 || fn.DevOnlyReview != 1 || fn.FixNow != 0 {
		t.Fatalf("funnel = %+v", fn)
	}
	var b strings.Builder
	writeReviewSection(&b, triageView{Funnel: *fn, Unresolved: []models.Finding{f}})
	for _, want := range []string{"does not meet the advisory&#39;s condition", "no flag found", "1 with exploit evidence"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("review section lacks %q:\n%s", want, b.String())
		}
	}
}
