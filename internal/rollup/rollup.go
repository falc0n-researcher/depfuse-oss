package rollup

import (
	"sort"

	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// UpgradeRollup groups findings under a declared dependency for remediation planning.
type UpgradeRollup struct {
	// Project is the finding's project in a multi-project scan: each
	// project upgrades its own copy, so roll-ups never span projects.
	Project      string
	RootName     string
	RootVersion  string
	FindingCount int
	PackageCount int
	Worst        models.Priority
	// FixVersion is the version of the root itself that clears the root's own
	// findings, free of known advisories when such a version exists; empty when the root has none or no fix exists.
	// Fixes of transitive packages never go here: a qs fix is not an
	// express version.
	FixVersion string
	// Breaking and FixAdvisories describe FixVersion, see models.Remediation.
	Breaking      bool
	FixAdvisories *int
	// Transitive lists the packages below the root with findings, each with
	// its own fix. Clearing them means a root release that pulls the fixed
	// version, or an override.
	Transitive []PackageFix
	Packages   []string
	// Compromised is set when the root's own installed version is a
	// malicious or sabotaged release: the action is removal, not an upgrade.
	Compromised bool
}

// PackageFix is one transitive package and the smallest version of it that
// clears all of its findings ("" when some finding has no fix).
type PackageFix struct {
	Name       string
	Installed  string
	FixVersion string
	// Breaking and FixAdvisories describe FixVersion, see models.Remediation.
	Breaking      bool
	FixAdvisories *int
}

// BuildUpgradeRollup suggests direct-dependency upgrades that clear the most findings.
func BuildUpgradeRollup(components []models.Component, findings []models.Finding) []UpgradeRollup {
	directVer := map[string]string{}
	for _, c := range components {
		if c.Direct {
			directVer[c.Name] = c.Version
		}
	}

	type pkgFix struct {
		installed string
		fix       string
		noFix     bool
		breaking  bool // describes fix, like left
		left      *int
	}
	type bucket struct {
		project     string
		root        string
		version     string
		compromised bool
		findings    []models.Finding
		pkgs        map[string]*pkgFix
		worst       models.Priority
	}
	groups := map[string]*bucket{}

	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		root := f.Component.Name
		if len(f.Component.Path) > 0 {
			root = f.Component.Path[0]
		} else if !f.Component.Direct {
			continue
		}
		key := f.Project + "\x00" + root
		b := groups[key]
		if b == nil {
			b = &bucket{project: f.Project, root: root, pkgs: map[string]*pkgFix{}, worst: models.PriorityP4}
			if f.Project == "" {
				// Components of a multi-project scan mix projects, so the
				// declared version is only looked up for a single project.
				b.version = directVer[root]
			}
			groups[key] = b
		}
		if b.version == "" && f.Component.Name == root {
			b.version = f.Component.Version
		}
		b.findings = append(b.findings, f)
		if f.Component.Name == root && f.Classification.Signals.Malicious {
			b.compromised = true
		}
		p := b.pkgs[f.Component.Name]
		if p == nil {
			p = &pkgFix{installed: f.Component.Version}
			b.pkgs[f.Component.Name] = p
		}
		if f.Classification.Priority < b.worst {
			b.worst = f.Classification.Priority
		}
		// One version must clear every finding on the package, so the fix
		// is the largest of the per-finding minimal fixes.
		if fix := bestFixVersion(f); fix != "" {
			if top := maxFixVersion(p.fix, fix); top != p.fix {
				p.fix, p.breaking, p.left = top, f.Remediation.Breaking, f.Remediation.FixAdvisories
			}
		} else {
			p.noFix = true
		}
	}

	out := make([]UpgradeRollup, 0, len(groups))
	for _, b := range groups {
		if len(b.findings) == 0 {
			continue
		}
		pkgs := make([]string, 0, len(b.pkgs))
		for name := range b.pkgs {
			pkgs = append(pkgs, name)
		}
		sort.Strings(pkgs)
		r := UpgradeRollup{
			Project:      b.project,
			RootName:     b.root,
			RootVersion:  b.version,
			FindingCount: len(b.findings),
			PackageCount: len(b.pkgs),
			Worst:        b.worst,
			Packages:     pkgs,
			Compromised:  b.compromised,
		}
		for _, name := range pkgs {
			p := b.pkgs[name]
			fix := PackageFix{Name: name, Installed: p.installed}
			if !p.noFix {
				fix.FixVersion, fix.Breaking, fix.FixAdvisories = p.fix, p.breaking, p.left
			}
			if name == b.root {
				r.FixVersion, r.Breaking, r.FixAdvisories = fix.FixVersion, fix.Breaking, fix.FixAdvisories
				continue
			}
			r.Transitive = append(r.Transitive, fix)
		}
		out = append(out, r)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Worst != out[j].Worst {
			return out[i].Worst < out[j].Worst
		}
		if out[i].FindingCount != out[j].FindingCount {
			return out[i].FindingCount > out[j].FindingCount
		}
		if out[i].RootName != out[j].RootName {
			return out[i].RootName < out[j].RootName
		}
		return out[i].Project < out[j].Project
	})
	return out
}

// bestFixVersion is the finding's minimal forward fix, from remediation
// (which skips fixes at or below the installed version, i.e. other branches).
func bestFixVersion(f models.Finding) string {
	if f.Remediation != nil && f.Remediation.FixAvailable {
		return f.Remediation.FixVersion
	}
	return ""
}

func maxFixVersion(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if semver.CompareStr(b, a) > 0 {
		return b
	}
	return a
}
