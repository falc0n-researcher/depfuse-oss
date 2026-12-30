package scan

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/brief"
	"github.com/falc0n-researcher/depfuse-oss/internal/classify"
	"github.com/falc0n-researcher/depfuse-oss/internal/clock"
	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/inventory"
	"github.com/falc0n-researcher/depfuse-oss/internal/match"
	"github.com/falc0n-researcher/depfuse-oss/internal/remediation"
	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/internal/resolve"
	"github.com/falc0n-researcher/depfuse-oss/internal/verdict"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// snapshotModeFor reports which OSV/intel index served this scan: the live
// online API, a full offline `depfuse collect` database, or the embedded
// weaponized-only snapshot bundled with the binary.
func snapshotModeFor(store *intel.Store, opts Options) string {
	if !opts.local() {
		return resolve.SnapshotModeOnline
	}
	if store != nil && store.IsWeaponizedOnly() {
		return resolve.SnapshotModeEmbeddedSnapshot
	}
	if store != nil && store.DBSource() == intel.SourceBundle {
		return resolve.SnapshotModeDailyBundle
	}
	return resolve.SnapshotModeFullOfflineDB
}

// classifyFindings builds one finding per advisory match with its exploit
// classification and remediation. Verdicts come later (applyVerdicts), once
// reachability is known.
func (r *Runner) classifyFindings(store *intel.Store, componentMatches []match.ComponentMatch) ([]models.Finding, error) {
	classifier := &classify.Classifier{Store: store}
	var findings []models.Finding
	catalogs := map[string]remediation.Catalog{}

	for _, cm := range componentMatches {
		for _, cve := range cm.Matches {
			advisoryID := cve.AdvisoryID()
			if advisoryID == "" {
				continue
			}
			if cve.CVEID == "" {
				cve.CVEID = advisoryID
			}
			cve.Aliases = normalizeAliases(cve)
			class, err := classifier.Classify(cve)
			if err != nil {
				return nil, fmt.Errorf("classify %s: %w", advisoryID, err)
			}
			rem := remediation.Assess(cm.Component.Version, fixedVersionsFor(cve, cm.Component.Name))
			catalog, seen := catalogs[cm.Component.Name]
			if !seen {
				if c := store.Catalog(cm.Component.Name); c != nil {
					catalog = c
				}
				catalogs[cm.Component.Name] = catalog
			}
			remediation.PreferClean(&rem, catalog)
			rem.Compromised = class.Signals.Malicious
			rem.Sabotage = class.Signals.Sabotage
			findings = append(findings, models.Finding{
				Component:      cm.Component,
				CveMatch:       cve,
				Classification: class,
				Remediation:    &rem,
				ExposureNote:   report.ExposureNote(cm.Component),
			})
		}
	}
	return findings, nil
}

// applyVerdicts assigns FIX NOW / REVIEW / SUPPRESSED from reachability and
// exploit evidence, then writes receipts and briefings and ranks findings.
func applyVerdicts(findings []models.Finding) {
	for i := range findings {
		f := &findings[i]
		f.Verdict, f.VerdictReason = verdict.Compute(f.Component, f.CveMatch, f.Classification, f.Reachability)
		f.Receipts = verdict.BuildReceipts(f.Component, f.CveMatch, f.Classification, f.Reachability)
		f.Briefing = brief.Render(f.Component, f.CveMatch, f.Classification, f.Verdict, f.VerdictReason, f.Remediation)
		if f.Classification.Priority <= models.PriorityP2 && !brief.ValidateGrounding(f.Classification, f.Briefing) {
			fmt.Fprintf(osStderr(), "warning: briefing for %s lacks grounded evidence\n", f.CveMatch.AdvisoryID())
		}
	}
	report.Rank(findings)
}

func fixedVersionsFor(cve models.CveMatch, pkg string) []string {
	return cve.FixedVersionsFor(pkg)
}

func buildResult(store *intel.Store, root string, opts Options, components []models.Component, active, suppressed, accepted []models.Finding, start time.Time, osvStats match.Stats, tree resolve.TreeStats) models.ScanResult {
	if active == nil {
		active = []models.Finding{} // "findings": [] in JSON, not null
	}
	hash, _ := store.Hash()
	reopened := 0
	for _, f := range active {
		if f.Reopened {
			reopened++
		}
	}
	meta := models.ScanMeta{
		Timestamp:       clock.Now(),
		SnapshotVersion: store.Version(),
		SnapshotHash:    hash,
		InputPath:       firstNonEmpty(root, opts.RepoURL, opts.Package),
		InputHash:       inputHash(root, opts.RepoURL, opts.Package),
		DurationMS:      clock.SinceMS(start),
		ComponentCount:  len(components),
		FindingCount:    len(active),
		OSVCacheHits:    osvStats.OSVCacheHits,
		OSVQueries:      osvStats.OSVQueries,
		OSVChunks:       osvStats.OSVChunks,
		SuppressedCount: len(suppressed),
		AcceptedCount:   len(accepted),
		ReopenedCount:   reopened,
	}
	// With a pinned clock (SOURCE_DATE_EPOCH) the output must be reproducible,
	// so run telemetry that depends on cache warmth is left out.
	if _, pinned := clock.Pinned(); pinned {
		meta.OSVCacheHits, meta.OSVQueries, meta.OSVChunks = 0, 0, 0
	}
	if tree.Total > 0 && (tree.Transitive > 0 || tree.Root != "") {
		meta.DependencyTree = &models.DependencyTreeMeta{
			Total: tree.Total, Direct: tree.Direct, Transitive: tree.Transitive, Root: tree.Root,
		}
	}
	if opts.Package == "" && opts.RepoURL == "" {
		invTree := inventory.BuildTree(components, active)
		meta.Coverage = resolve.ComputeCoverage(root, components, tree, invTree.Stats.Orphan, snapshotModeFor(store, opts))
	}
	return models.ScanResult{
		SchemaVersion: models.CurrentSchemaVersion,
		Meta:          meta,
		Summary:       report.Summarize(active),
		Findings:      active,
		Suppressed:    suppressed,
		Accepted:      accepted,
		Components:    components,
		Unresolved:    resolve.UnresolvedComponents(components),
	}
}

func scanExitCode(opts Options, result models.ScanResult, active, suppressed []models.Finding) int {
	cov := result.Meta.Coverage
	// Incomplete lockfile coverage always fails — a partial scan must not look like success.
	if cov != nil && cov.IsIncomplete() {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			report.Annotate(osStderr(), "error", "Depfuse scan incomplete", cov.Message)
		}
		return 1
	}
	if opts.FailOnCoverageWarning && cov != nil && cov.Status == resolve.CoveragePartial {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			report.Annotate(osStderr(), "warning", "Depfuse coverage warning", cov.Message)
		}
		return 1
	}
	if !opts.CI {
		return 0
	}
	failOn, err := verdict.ParseFailOn(opts.FailOn)
	if err != nil {
		fmt.Fprintf(osStderr(), "error: %v\n", err)
		return 1
	}
	failures := report.CIFailures(active, failOn)
	if len(failures) == 0 {
		if os.Getenv("GITHUB_ACTIONS") == "true" && len(suppressed) > 0 {
			report.EmitGitHubSuppressionWarnings(osStderr(), suppressed)
		}
		return 0
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		report.EmitGitHubAnnotations(osStderr(), failures)
		if len(suppressed) > 0 {
			report.EmitGitHubSuppressionWarnings(osStderr(), suppressed)
		}
	}
	return 1
}

// normalizeAliases returns the advisory's identifiers — its aliases plus its
// own CVE, OSV and GHSA ids — sorted and de-duplicated. Which ids the alias
// table already knows depends on earlier scans and on which cache served the
// advisory; the normalized set does not, so output is reproducible.
func normalizeAliases(cve models.CveMatch) []string {
	seen := map[string]bool{"": true}
	var out []string
	for _, id := range append([]string{cve.CVEID, cve.OSVID, cve.GHSAID}, cve.Aliases...) {
		id = strings.TrimSpace(id)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
