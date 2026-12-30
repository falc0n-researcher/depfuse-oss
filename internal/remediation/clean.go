package remediation

import (
	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// Catalog is what the advisory index knows about one package's versions.
type Catalog interface {
	// FixedVersions lists every fixed version any advisory names. They are
	// the only versions known to be published without asking the registry.
	FixedVersions() []string
	// Affecting counts the known advisories that affect a version.
	Affecting(version string) int
}

// PreferClean moves the recommendation from the smallest version that clears
// one advisory to the smallest that no known advisory affects. fastify 5.0.0
// needs 5.3.2 for one advisory, but 5.3.2 has another, fixed in 5.8.5.
//
// The version that clears just this advisory stays in MinimalFixVersion. When
// no known version is clean the recommendation does not change, and
// FixAdvisories says how many advisories still affect it.
func PreferClean(r *models.Remediation, c Catalog) {
	if !r.FixAvailable || c == nil {
		return
	}
	minimal := r.FixVersion
	n := c.Affecting(minimal)
	if n > 0 {
		if clean := smallestClean(r.Installed, minimal, c); clean != "" {
			setFix(r, clean)
			r.MinimalFixVersion = minimal
			n = 0
		}
	}
	r.FixAdvisories = &n
}

func smallestClean(installed, from string, c Catalog) string {
	min, ok := semver.Parse(from)
	if !ok {
		return ""
	}
	iv, instOK := semver.Parse(installed)
	// A stable install is not sent to a prerelease.
	stable := instOK && len(iv.Prerelease) == 0 && len(min.Prerelease) == 0
	var best semver.Version
	bestStr := ""
	for _, raw := range c.FixedVersions() {
		v, ok := semver.Parse(raw)
		if !ok || semver.Compare(v, min) <= 0 || stable && len(v.Prerelease) > 0 {
			continue
		}
		if bestStr != "" && semver.Compare(v, best) >= 0 || c.Affecting(raw) > 0 {
			continue
		}
		best, bestStr = v, raw
	}
	return bestStr
}
