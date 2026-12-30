package models

import (
	"sort"
	"strings"
	"time"
)

// AffectedPackage is one package entry from an OSV advisory affected list.
type AffectedPackage struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem,omitempty"`
	FixedVersion string `json:"fixedVersion,omitempty"` // first fix, for display
	// FixedVersions holds every fix the advisory publishes for this package,
	// one per affected branch (e.g. 1.2.5 and 2.0.3).
	FixedVersions []string `json:"fixedVersions,omitempty"`
}

// CveMatch is a CVE matched to a component via OSV.
type CveMatch struct {
	CVEID            string            `json:"cveId"`
	OSVID            string            `json:"osvId,omitempty"`
	GHSAID           string            `json:"ghsaId,omitempty"`
	Aliases          []string          `json:"aliases,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Details          string            `json:"details,omitempty"`
	Severity         string            `json:"severity,omitempty"`
	Published        time.Time         `json:"published,omitempty"`
	FixedVersions    []string          `json:"fixedVersions,omitempty"`
	AffectedPackages []AffectedPackage `json:"affectedPackages,omitempty"`
	References       []string          `json:"references,omitempty"`
	// Malicious marks an advisory for a version an attacker published (an OSV
	// MAL- record, or a GitHub advisory filed as embedded malicious code).
	// Such a finding is a compromised version, not a vulnerability: there is
	// no vulnerable function to be unreached, so it is always FIX NOW.
	Malicious bool `json:"malicious,omitempty"`
}

// maliciousCWEs are the CWE ids GitHub uses for published malware:
// CWE-506 Embedded Malicious Code, CWE-912 Hidden Functionality.
var maliciousCWEs = map[string]bool{"CWE-506": true, "CWE-912": true}

// MaliciousAdvisory reports whether an advisory describes a compromised
// version: an OSV malicious-package record (id or alias prefixed "MAL-"), or
// a record tagged with a malware CWE, or one titled "Malicious Package in X":
// GitHub's oldest malware advisories (2020) carry that title and no CWE.
func MaliciousAdvisory(id, summary string, aliases, cwes []string) bool {
	if strings.HasPrefix(id, "MAL-") || strings.HasPrefix(summary, "Malicious Package in ") {
		return true
	}
	for _, a := range aliases {
		if strings.HasPrefix(a, "MAL-") {
			return true
		}
	}
	for _, c := range cwes {
		if maliciousCWEs[strings.ToUpper(strings.TrimSpace(c))] {
			return true
		}
	}
	return false
}

// IsMalicious reports whether the match is a compromised version.
func (c CveMatch) IsMalicious() bool {
	if c.Malicious {
		return true
	}
	return MaliciousAdvisory(c.OSVID, c.Summary, append([]string{c.CVEID, c.GHSAID}, c.Aliases...), nil)
}

// NPMAffectedPackages returns deduplicated npm entries from the advisory affected list.
// FixedVersionsFor returns the fixes this advisory publishes for pkg. An
// advisory can name several packages (next and @next/swc, or a library and
// its CLI); their fix lines differ, so the merged FixedVersions list must not
// be applied to pkg when the advisory lists pkg's own. A package the advisory
// lists without a fix gets none. When the advisory does not list pkg at all,
// the merged list is the only data there is.
func (c CveMatch) FixedVersionsFor(pkg string) []string {
	found := false
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, p := range c.AffectedPackages {
		if p.Name != pkg || (p.Ecosystem != "" && p.Ecosystem != "npm") {
			continue
		}
		found = true
		for _, v := range p.FixedVersions {
			add(v)
		}
		add(p.FixedVersion)
	}
	if !found {
		return c.FixedVersions
	}
	return out
}

func (c CveMatch) NPMAffectedPackages() []AffectedPackage {
	seen := map[string]bool{}
	var out []AffectedPackage
	for _, p := range c.AffectedPackages {
		if p.Name == "" || (p.Ecosystem != "" && p.Ecosystem != "npm") {
			continue
		}
		if seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// AdvisoryID returns the best identifier for a matched advisory (CVE, GHSA, or OSV id).
func (c CveMatch) AdvisoryID() string {
	if c.CVEID != "" {
		return c.CVEID
	}
	if c.GHSAID != "" {
		return c.GHSAID
	}
	if c.OSVID != "" {
		return c.OSVID
	}
	for _, a := range c.Aliases {
		if a != "" {
			return a
		}
	}
	return ""
}
