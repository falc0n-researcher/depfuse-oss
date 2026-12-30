package resolve

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

const (
	CoverageComplete   = "complete"
	CoveragePartial    = "partial"
	CoverageIncomplete = "incomplete"
)

// Snapshot modes describe which OSV/intel index backed a scan.
const (
	SnapshotModeOnline           = "online"
	SnapshotModeFullOfflineDB    = "full-offline-db"
	SnapshotModeDailyBundle      = "daily-bundle"
	SnapshotModeEmbeddedSnapshot = "embedded-snapshot"
)

// ComputeCoverage summarizes lockfile and transitive resolution completeness.
// peerDependencyCount is the number of packages present in the lockfile with
// no tracked parent in the dependency graph (optional/peer deps whose
// ancestry isn't recorded) — they are still scanned, but not shown in the
// dependency-path tree. snapshotMode records which OSV/intel index served
// this scan (see the SnapshotMode* constants).
func ComputeCoverage(root string, components []models.Component, tree TreeStats, peerDependencyCount int, snapshotMode string) *models.ScanCoverageMeta {
	if root == "" {
		return nil
	}
	_, lockPath := FindLockfile(root, root)
	hasLockfile := lockPath != ""
	unresolved := UnresolvedComponents(components)

	direct := 0
	for _, c := range components {
		if c.Direct {
			direct++
		}
	}

	meta := &models.ScanCoverageMeta{
		Status:              CoverageComplete,
		HasLockfile:         hasLockfile,
		ManifestOnly:        !hasLockfile && UsesManifestOnlyResolution(components),
		UnresolvedCount:     len(unresolved),
		DirectCount:         direct,
		TransitiveCount:     tree.Transitive,
		TotalCount:          len(components),
		PeerDependencyCount: peerDependencyCount,
		SnapshotMode:        snapshotMode,
	}

	switch {
	case len(unresolved) > 0:
		meta.Status = CoverageIncomplete
		meta.Message = fmt.Sprintf("SCAN INCOMPLETE — %d/%d dependencies could not be pinned and were not scanned",
			len(unresolved), len(components))
	case hasLockfile && len(components) == 0 && declaresPackages(root):
		meta.Status = CoverageIncomplete
		meta.Message = "SCAN INCOMPLETE — package.json declares dependencies but no package could be read from the lockfile"
	case !hasLockfile && tree.Transitive == 0:
		meta.Status = CoverageIncomplete
		meta.Message = "SCAN INCOMPLETE — no lockfile; only direct dependencies scanned, transitive deps not covered"
	case !hasLockfile && tree.Transitive > 0:
		meta.Status = CoveragePartial
		meta.Message = fmt.Sprintf("Partial coverage — no lockfile; %d transitive packages resolved via registry tree (not lockfile-pinned)",
			tree.Transitive)
	case snapshotMode == SnapshotModeEmbeddedSnapshot:
		meta.Status = CoveragePartial
		meta.Message = "Lockfile resolution complete, but matched against the embedded weaponized-only index — quiet/non-tiering advisories are not covered until the daily bundle is fetched or `depfuse collect` runs"
	default:
		meta.Message = "Lockfile resolution — full transitive dependency tree scanned"
	}
	return meta
}

// declaresPackages reports whether root's package.json asks for a package
// that a lockfile must then list. Workspace, link and file specs need not be.
func declaresPackages(root string) bool {
	data, err := safefile.Read(filepath.Join(root, "package.json"), safefile.MaxConfig)
	if err != nil {
		return false
	}
	var m struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &m) != nil {
		return false
	}
	for _, deps := range []map[string]string{m.Dependencies, m.DevDependencies} {
		for _, spec := range deps {
			local := false
			for _, p := range []string{"workspace:", "link:", "file:", "portal:", ".", "/", "~/"} {
				local = local || strings.HasPrefix(spec, p)
			}
			if !local {
				return true
			}
		}
	}
	return false
}
