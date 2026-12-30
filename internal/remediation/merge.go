package remediation

import (
	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// MergeAdvisories folds other into keep when both describe the same CVE, so
// one finding stands for both. OSV can hold two advisories for one CVE with
// different fixes (netmask: 1.1.0 and 2.0.1); the merged fix clears both.
// installed may be empty when no version is known.
func MergeAdvisories(keep *models.CveMatch, other models.CveMatch, pkg, installed string) {
	keep.Malicious = keep.Malicious || other.Malicious
	have := map[string]bool{keep.CVEID: true, keep.OSVID: true}
	for _, a := range keep.Aliases {
		have[a] = true
	}
	aliases := append([]string(nil), keep.Aliases...)
	for _, a := range append([]string{other.OSVID, other.CVEID}, other.Aliases...) {
		if a != "" && !have[a] {
			have[a] = true
			aliases = append(aliases, a)
		}
	}
	keep.Aliases = aliases
	if keep.Summary == "" {
		keep.Summary = other.Summary
	}
	if keep.Severity == "" {
		keep.Severity = other.Severity
	}

	theirs := other.FixedVersionsFor(pkg)
	a := Assess(installed, keep.FixedVersionsFor(pkg)).FixVersion
	b := Assess(installed, theirs).FixVersion
	if b == "" || a != "" && semver.CompareStr(b, a) <= 0 {
		return // the kept fix already clears the other advisory
	}
	// Drop fixes that clear only the kept advisory.
	var fixes []string
	for _, v := range append(append([]string(nil), keep.FixedVersionsFor(pkg)...), theirs...) {
		if semver.CompareStr(v, b) >= 0 && !contains(fixes, v) {
			fixes = append(fixes, v)
		}
	}
	affected := []models.AffectedPackage{{Name: pkg, Ecosystem: "npm", FixedVersion: b, FixedVersions: fixes}}
	for _, p := range keep.AffectedPackages {
		if p.Name != pkg {
			affected = append(affected, p)
		}
	}
	keep.AffectedPackages = affected
	keep.FixedVersions = fixes
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
