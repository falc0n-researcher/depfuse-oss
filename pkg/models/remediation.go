package models

import "fmt"

// UpgradeJump is the semver distance from the installed version to the minimal
// published fix — the blast radius of the remediation upgrade.
type UpgradeJump string

const (
	JumpNone    UpgradeJump = ""        // no published fix at all
	JumpPatch   UpgradeJump = "patch"   // x.y.Z — safest
	JumpMinor   UpgradeJump = "minor"   // x.Y.z — usually safe
	JumpMajor   UpgradeJump = "major"   // X.y.z — likely breaking
	JumpUnknown UpgradeJump = "unknown" // versions unparseable, or fixes exist but none forward of installed
)

// Remediation describes how to fix a finding and how painful that fix is —
// the bridge from "this is risky" to "here is the cheapest safe action".
type Remediation struct {
	Installed  string `json:"installed,omitempty"`
	FixVersion string `json:"fixVersion,omitempty"` // recommended version, newer than installed
	// MinimalFixVersion is the smallest version that clears this advisory,
	// set when FixVersion is higher because that one has other advisories.
	MinimalFixVersion string `json:"minimalFixVersion,omitempty"`
	// FixAdvisories counts known advisories that affect FixVersion. Nil when
	// the advisory index was not available to check.
	FixAdvisories *int        `json:"fixAdvisories,omitempty"`
	Jump          UpgradeJump `json:"jump,omitempty"`
	Breaking      bool        `json:"breaking,omitempty"` // true when the jump is a major bump
	FixAvailable  bool        `json:"fixAvailable"`       // a usable forward fix exists
	// Compromised: the installed version was published with malicious code,
	// so the action is removal, not an upgrade for a bug.
	Compromised bool `json:"compromised,omitempty"`
	// Sabotage: a Compromised release its maintainer broke on purpose;
	// remove it, no secret rotation needed.
	Sabotage bool `json:"sabotage,omitempty"`
}

// FixNote says what is known about other advisories on the recommended
// version, or "" when there is nothing to add.
func (r Remediation) FixNote() string {
	switch {
	case !r.FixAvailable:
		return ""
	case r.MinimalFixVersion != "":
		return r.MinimalFixVersion + " clears this advisory but has others"
	case r.FixAdvisories != nil && *r.FixAdvisories > 0:
		return RemainingNote(*r.FixAdvisories)
	}
	return ""
}

// RemainingNote words the case where no known version is free of advisories.
func RemainingNote(n int) string {
	if n == 1 {
		return "1 other advisory still affects it, no clean version known"
	}
	return fmt.Sprintf("%d other advisories still affect it, no clean version known", n)
}

// Label is the compact human-readable remediation summary for the Fix column.
func (r Remediation) Label() string {
	if r.Compromised {
		if r.FixAvailable {
			return "remove · " + r.FixVersion
		}
		return "remove version"
	}
	if !r.FixAvailable {
		switch r.Jump {
		case JumpUnknown:
			return "see advisory"
		default:
			return "no fix yet"
		}
	}
	switch r.Jump {
	case JumpMajor:
		return r.FixVersion + " (major)"
	case JumpMinor:
		return r.FixVersion + " (minor)"
	case JumpPatch:
		return r.FixVersion + " (patch)"
	default:
		return r.FixVersion
	}
}

// UpgradeLine is the verbose one-line remediation directive.
func (r Remediation) UpgradeLine(pkg string) string {
	if r.Compromised && r.Sabotage {
		line := "Remove " + pkg + "@" + r.Installed + " (deliberately broken by its maintainer)"
		if r.FixAvailable {
			return line + " — move to " + r.FixVersion
		}
		return line + " — pin the last good release"
	}
	if r.Compromised {
		line := "Remove " + pkg + "@" + r.Installed + " (published with malicious code)"
		if r.FixAvailable {
			line += " — move to " + r.FixVersion
		} else {
			line += " — pin the last known-good version"
		}
		return line + "; rotate secrets on any machine that installed it"
	}
	if !r.FixAvailable {
		if r.Jump == JumpUnknown {
			return "No clean forward upgrade — see advisory for the fixed branch"
		}
		return "No fixed version published yet — pin/override or remove the dependency"
	}
	line := "Upgrade " + pkg + " " + r.Installed + " → " + r.FixVersion
	switch r.Jump {
	case JumpMajor:
		line += " (major — review breaking changes)"
	case JumpMinor:
		line += " (minor)"
	case JumpPatch:
		line += " (patch — low risk)"
	}
	if note := r.FixNote(); note != "" {
		line += "; " + note
	}
	return line
}
