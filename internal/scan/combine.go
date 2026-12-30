package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/cli/ui"
	"github.com/falc0n-researcher/depfuse-oss/internal/clock"
	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/internal/resolve"
	"github.com/falc0n-researcher/depfuse-oss/internal/sanitize"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// runProjects scans each project on its own, so reachability, scope and
// "loaded" analysis stay per lockfile, and combines the results.
func (r *Runner) runProjects(ctx context.Context, store *intel.Store, opts Options, projects []project, skipped []models.SkippedLockfile, prog *ui.Progress, start time.Time) (models.ScanResult, int, error) {
	var parts []models.ScanResult
	var summaries []models.ProjectSummary
	for i, p := range projects {
		label := p.Label()
		done := prog.Step(fmt.Sprintf("Project %d/%d  %s", i+1, len(projects), label))
		o := opts
		o.preparedRoot = p.Dir
		o.inputRoot = p.Root
		o.RepoURL = ""
		o.SkipEmit = true
		o.Delta = false
		res, _, err := r.runProject(ctx, store, o, ui.NewProgress(osStderr(), true), time.Now())
		if err != nil {
			done("failed")
			fmt.Fprintf(osStderr(), "warning: %s could not be scanned: %v\n", label, err)
			summaries = append(summaries, models.ProjectSummary{Label: label, Path: p.Dir, Root: p.Root, Coverage: resolve.CoverageIncomplete, Error: err.Error()})
			continue
		}
		done(fmt.Sprintf("%d packages · %d findings", res.Meta.ComponentCount, len(res.Findings)))
		for _, list := range []*[]models.Finding{&res.Findings, &res.Suppressed, &res.Accepted} {
			for j := range *list {
				(*list)[j].Project = label
			}
		}
		s := models.ProjectSummary{
			Label: label, Path: p.Dir, Root: p.Root, Project: res.Meta.Project, Role: res.Meta.Role,
			Components: res.Meta.ComponentCount, Summary: res.Summary,
		}
		if res.Meta.Coverage != nil {
			s.Coverage = res.Meta.Coverage.Status
		}
		summaries = append(summaries, s)
		res.Meta.InputPath = label
		parts = append(parts, res)
	}

	result := combineResults(store, opts, parts, summaries, skipped, start)
	active := result.Findings
	exitCode := scanExitCode(opts, result, active, result.Suppressed)
	sanitize.Value(&result)
	if !opts.SkipEmit {
		if err := emitOutput(opts, result); err != nil {
			return result, 1, err
		}
	}
	return result, exitCode, nil
}

func combineResults(store *intel.Store, opts Options, parts []models.ScanResult, summaries []models.ProjectSummary, skipped []models.SkippedLockfile, start time.Time) models.ScanResult {
	hash, _ := store.Hash()
	out := models.ScanResult{SchemaVersion: models.CurrentSchemaVersion, Packages: map[string]models.PackageContext{}}
	meta := models.ScanMeta{
		Timestamp:        clock.Now(),
		SnapshotVersion:  store.Version(),
		SnapshotHash:     hash,
		DurationMS:       clock.SinceMS(start),
		Projects:         summaries,
		SkippedLockfiles: skipped,
	}
	var hashes []string
	tree := &models.DependencyTreeMeta{}
	cov := &models.ScanCoverageMeta{Status: resolve.CoverageComplete, HasLockfile: true}
	var incomplete, partial []string
	for _, s := range summaries {
		switch s.Coverage {
		case resolve.CoverageIncomplete:
			incomplete = append(incomplete, s.Label)
		case resolve.CoveragePartial:
			partial = append(partial, s.Label)
		}
	}
	out.Findings = []models.Finding{} // "findings": [] in JSON, not null
	for _, p := range parts {
		hashes = append(hashes, p.Meta.InputHash)
		out.Findings = append(out.Findings, p.Findings...)
		out.Suppressed = append(out.Suppressed, p.Suppressed...)
		out.Accepted = append(out.Accepted, p.Accepted...)
		out.Unresolved = append(out.Unresolved, p.Unresolved...)
		out.Components = append(out.Components, p.Components...)
		for k, v := range p.Packages {
			out.Packages[k] = v
		}
		meta.ComponentCount += p.Meta.ComponentCount
		meta.SuppressedCount += p.Meta.SuppressedCount
		meta.AcceptedCount += p.Meta.AcceptedCount
		meta.ReopenedCount += p.Meta.ReopenedCount
		meta.OSVCacheHits += p.Meta.OSVCacheHits
		meta.OSVQueries += p.Meta.OSVQueries
		meta.OSVChunks += p.Meta.OSVChunks
		if t := p.Meta.DependencyTree; t != nil {
			tree.Total += t.Total
			tree.Direct += t.Direct
			tree.Transitive += t.Transitive
		}
		if c := p.Meta.Coverage; c != nil {
			cov.HasLockfile = cov.HasLockfile && c.HasLockfile
			cov.UnresolvedCount += c.UnresolvedCount
			cov.DirectCount += c.DirectCount
			cov.TransitiveCount += c.TransitiveCount
			cov.TotalCount += c.TotalCount
			cov.PeerDependencyCount += c.PeerDependencyCount
			cov.SnapshotMode = c.SnapshotMode
		}
		if rm := p.Meta.Reachability; rm != nil {
			if meta.Reachability == nil {
				meta.Reachability = &models.ReachabilityMeta{Analyzer: rm.Analyzer, SymbolsVersion: rm.SymbolsVersion, SymbolsHash: rm.SymbolsHash}
			}
			meta.Reachability.FilesParsed += rm.FilesParsed
			meta.Reachability.FilesFailed += rm.FilesFailed
			for _, f := range rm.FailedFiles {
				meta.Reachability.FailedFiles = append(meta.Reachability.FailedFiles, p.Meta.InputPath+": "+f)
			}
		}
		if meta.VerdictPolicy == nil {
			meta.VerdictPolicy = p.Meta.VerdictPolicy
		}
		if meta.Feeds == nil {
			meta.Feeds = p.Meta.Feeds
		}
	}
	switch {
	case len(incomplete) > 0:
		cov.Status = resolve.CoverageIncomplete
		cov.Message = fmt.Sprintf("%d of %d projects incomplete: %s", len(incomplete), len(summaries), strings.Join(incomplete, ", "))
	case len(partial) > 0:
		cov.Status = resolve.CoveragePartial
		cov.Message = fmt.Sprintf("%d of %d projects partial: %s", len(partial), len(summaries), strings.Join(partial, ", "))
	default:
		cov.Message = fmt.Sprintf("%d projects, each resolved from its lockfile", len(summaries))
	}
	meta.Coverage = cov
	if tree.Total > 0 {
		meta.DependencyTree = tree
	}
	meta.InputPath = strings.Join(uniqueInputs(opts), ", ")
	sort.Strings(hashes)
	sum := sha256.Sum256([]byte(strings.Join(hashes, "\n")))
	meta.InputHash = hex.EncodeToString(sum[:8])
	meta.FindingCount = len(out.Findings)
	if _, pinned := clock.Pinned(); pinned {
		meta.OSVCacheHits, meta.OSVQueries, meta.OSVChunks = 0, 0, 0
	}
	report.Rank(out.Findings)
	out.Meta = meta
	out.Summary = report.Summarize(out.Findings)
	if meta.Reachability != nil {
		out.Summary.Funnel = report.ComputeFunnel(out.Findings)
	}
	out.ShowIgnored = opts.ShowSuppressed
	out.Verbose = opts.Verbose
	return out
}

func uniqueInputs(opts Options) []string {
	first := opts.RepoURL
	if first == "" {
		first = opts.Path
	}
	if first == "" {
		first = "."
	}
	return append([]string{first}, opts.Inputs...)
}
