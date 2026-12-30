package models

import "strings"

// Scope indicates whether a dependency is production or development.
type Scope string

const (
	ScopeProd Scope = "prod"
	ScopeDev  Scope = "dev"
)

// Component is a resolved npm package at an exact lockfile version.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	// ImportNames are the names this copy is installed under when an npm
	// alias ("lodash4": "npm:lodash@^4") makes them differ from Name. App
	// code imports the package by these names. Empty means Name only.
	ImportNames []string `json:"importNames,omitempty"`
	Scope       Scope    `json:"scope"`
	// ScopeExact is true when Scope comes from the package manager's own
	// record of the production tree (npm's lockfile "dev" flag), so a dev
	// scope means npm leaves the package out of a production install
	// (npm ci --omit=dev). Other formats guess scope from the manifest and
	// may label a transitive production package as dev; only an exact dev
	// scope may lower a verdict.
	ScopeExact bool `json:"-"`
	// DeclaredByApp is true when the root project or a workspace declares
	// this package and resolves to this copy (npm lockfile v2/v3 only).
	DeclaredByApp bool `json:"-"`
	// Bins are the command names the package installs (npm lockfile "bin").
	Bins []string `json:"-"`
	// InstallScript is true when the package runs code at install time
	// (npm lockfile "hasInstallScript"), so it is loaded whether or not
	// anything imports it.
	InstallScript bool `json:"-"`
	// LoadInfoMissing is true when the lockfile does not record whether the
	// package runs an install script, or, for a declared package with
	// commands, what the commands are called (pnpm 9, yarn). Then nothing
	// may claim the package is never loaded.
	LoadInfoMissing bool     `json:"-"`
	Direct          bool     `json:"direct"`
	Path            []string `json:"path,omitempty"`
	Manifest        string   `json:"manifest,omitempty"`
	LockfileRoot    string   `json:"lockfileRoot,omitempty"` // relative path to lockfile dir from scan root
	Spec            string   `json:"spec,omitempty"`         // original manifest range spec (manifest-only scans)
	Unresolved      bool     `json:"unresolved,omitempty"`   // true when no concrete version could be pinned
	// UnresolvedReason explains why, when Unresolved is true: "private-registry",
	// "not-found", "auth-required", "network-error", or "offline-mode". Empty
	// when Unresolved is false.
	UnresolvedReason string `json:"unresolvedReason,omitempty"`
	// PathConfidence is "exact" when Path reflects the true dependency chain
	// (npm lockfiles) or "low" when the lockfile format only yields a flat,
	// unranked package list (yarn/pnpm/bun) and Path is just [Name].
	PathConfidence string `json:"pathConfidence,omitempty"`
	// InstallPath is the lockfile install location (npm v2/v3), e.g.
	// "node_modules/sanitize-html/node_modules/lodash" for a nested copy.
	InstallPath string `json:"installPath,omitempty"`
	// Dependents are the third-party packages that load this exact installed
	// copy (empty when only app code uses it). Only authoritative when
	// DependentsKnown is true (npm lockfile v2/v3); other formats leave it
	// unknown and reachability must assume other packages may call into it.
	Dependents      []string `json:"dependents,omitempty"`
	DependentsKnown bool     `json:"dependentsKnown,omitempty"`
}

// InstalledAs returns the names code imports this copy by.
func (c Component) InstalledAs() []string {
	if len(c.ImportNames) > 0 {
		return c.ImportNames
	}
	return []string{c.Name}
}

// AppResolvable reports whether app code can import the copy installed at
// installPath: node_modules/<name> at the project root or in a workspace,
// rather than a copy nested inside another package. An empty path (lockfile
// formats without install paths) is assumed resolvable.
func AppResolvable(installPath string) bool {
	return installPath == "" || strings.Count(installPath, "node_modules/") <= 1
}
