package report

import "github.com/falc0n-researcher/depfuse-oss/pkg/models"

// buildHTMLPage renders the self-contained triage report: the funnel, the
// triage math, call-path evidence per finding, and how to reproduce it.
func buildHTMLPage(result models.ScanResult) string {
	return buildTriagePage(result)
}
