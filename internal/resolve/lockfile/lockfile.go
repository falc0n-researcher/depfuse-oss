package lockfile

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/purl"
	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// ManifestDeps holds direct dependency names and version specs from package.json.
type ManifestDeps struct {
	Prod  map[string]bool
	Dev   map[string]bool
	Specs map[string]string // name -> raw version spec (range or exact)
}

// PathConfidence values for models.Component.PathConfidence.
const (
	// PathConfidenceExact means Path reflects the true dependency chain,
	// reconstructed from a lockfile format with recorded parent/child edges
	// (npm package-lock v1/v2/v3).
	PathConfidenceExact = "exact"
	// PathConfidenceLow means the lockfile format only yields a flat,
	// unranked package list (yarn, pnpm, bun) — Path is just [Name], not a
	// verified dependency chain.
	PathConfidenceLow = "low"
)

// LoadManifestDeps reads package.json dependency sections.
func LoadManifestDeps(manifestPath string) (ManifestDeps, error) {
	data, err := safefile.Read(manifestPath, safefile.MaxLockfile)
	if err != nil {
		return ManifestDeps{}, err
	}
	var raw struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ManifestDeps{}, err
	}
	specs := make(map[string]string, len(raw.Dependencies)+len(raw.DevDependencies))
	for k, v := range raw.Dependencies {
		specs[k] = v
	}
	for k, v := range raw.DevDependencies {
		if _, ok := specs[k]; !ok {
			specs[k] = v
		}
	}
	return ManifestDeps{
		Prod:  keys(raw.Dependencies),
		Dev:   keys(raw.DevDependencies),
		Specs: specs,
	}, nil
}

// ParseManifestOnly returns direct dependencies when no lockfile exists.
//
// Exact specs (e.g. "4.17.20") are pinned immediately. Range specs are left
// Unresolved with the raw Spec preserved so the caller can resolve them against
// the npm registry (online) before matching — never silently treated as "*".
func ParseManifestOnly(manifestPath string, deps ManifestDeps) ([]models.Component, error) {
	build := func(name string, scope models.Scope) models.Component {
		var importNames []string
		spec := deps.Specs[name]
		if real, inner, ok := aliasTarget(spec); ok {
			if real != name {
				importNames = []string{name}
				name = real
			}
			spec = inner
		}
		c := models.Component{
			Name:        name,
			ImportNames: importNames,
			Scope:       scope,
			Direct:      true,
			Path:        []string{name},
			Manifest:    manifestPath,
			Spec:        spec,
		}
		if ver, ok := exactSpecVersion(spec); ok {
			c.Version = ver
			c.PURL = purl.NPM(name, ver)
		} else {
			c.Unresolved = true
			c.PURL = purl.NPM(name, "*")
		}
		return c
	}
	var out []models.Component
	for name := range deps.Prod {
		out = append(out, build(name, models.ScopeProd))
	}
	for name := range deps.Dev {
		out = append(out, build(name, models.ScopeDev))
	}
	return out, nil
}

// exactSpecVersion returns the concrete version when spec names a single version.
func exactSpecVersion(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	s = strings.TrimPrefix(s, "=")
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if !semver.IsExact(s) {
		return "", false
	}
	return s, true
}

type npmLock struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]npmLockPackage `json:"packages"`
	Dependencies    map[string]npmLockDep     `json:"dependencies"`
}

type npmLockPackage struct {
	// Name is recorded when it differs from the install path: an npm alias
	// installs lodash at node_modules/lodash4.
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	// PeerDependenciesMeta can name optional peers that npm leaves out of
	// peerDependencies (webpack's webpack-cli); the package still loads them.
	PeerDependenciesMeta map[string]json.RawMessage `json:"peerDependenciesMeta"`
	Bin                  json.RawMessage            `json:"bin"`
	HasInstallScript     bool                       `json:"hasInstallScript"`
}

// realName is the package's registry name, given the name it is installed as.
func (p npmLockPackage) realName(installed string) string {
	if p.Name != "" {
		return p.Name
	}
	return installed
}

// importNames returns the ImportNames of a copy installed under the given
// names: nil when none differs from the real name.
func importNames(name string, installed ...string) []string {
	out := append([]string(nil), installed...)
	sort.Strings(out)
	for _, n := range out {
		if n != name {
			return out
		}
	}
	return nil
}

// aliasTarget splits an "npm:real@^4" spec into the real package and range.
func aliasTarget(spec string) (name, rng string, ok bool) {
	inner, ok := strings.CutPrefix(strings.TrimSpace(spec), "npm:")
	if !ok || inner == "" || !strings.ContainsAny(inner[:1], "@abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_") {
		return "", "", false // "npm:^4": a range, no other name
	}
	if i := strings.LastIndex(inner, "@"); i > 0 {
		return inner[:i], inner[i+1:], true
	}
	return inner, "*", true
}

// bins returns the command names a lockfile entry installs. npm records
// "bin" as an object; a string means one command named after the package.
func (p npmLockPackage) bins(name string) []string {
	if len(p.Bin) == 0 {
		return nil
	}
	var m map[string]string
	if json.Unmarshal(p.Bin, &m) == nil {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	var s string
	if json.Unmarshal(p.Bin, &s) == nil && s != "" {
		if i := strings.LastIndex(name, "/"); i >= 0 {
			return []string{name[i+1:]}
		}
		return []string{name}
	}
	return nil
}

// npmAppDeclared returns the install paths the root project and workspace
// packages resolve their declared dependencies to.
func npmAppDeclared(packages map[string]npmLockPackage) map[string]bool {
	out := map[string]bool{}
	for pkgPath, pkg := range packages {
		if strings.Contains(pkgPath, "node_modules/") {
			continue
		}
		for _, deps := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.OptionalDependencies, pkg.PeerDependencies} {
			for name := range deps {
				if target := npmResolveFrom(packages, pkgPath, name); target != "" {
					out[target] = true
				}
			}
		}
	}
	return out
}

type npmLockDep struct {
	Version      string                `json:"version"`
	Dev          bool                  `json:"dev"`
	Dependencies map[string]npmLockDep `json:"dependencies"`
}

// ParseNPM parses package-lock.json v2/v3.
func ParseNPM(manifestPath string, deps ManifestDeps, lockPath string) ([]models.Component, error) {
	data, err := safefile.Read(lockPath, safefile.MaxLockfile)
	if err != nil {
		return nil, err
	}
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	if lock.LockfileVersion >= 2 && len(lock.Packages) > 0 {
		return parseNPMPackages(manifestPath, lock.Packages, deps)
	}
	return parseNPMLegacy(manifestPath, lock.Dependencies, deps)
}

func parseNPMPackages(manifestPath string, packages map[string]npmLockPackage, deps ManifestDeps) ([]models.Component, error) {
	paths := npmDependencyPaths(packages, deps)
	dependents := npmDependents(packages)
	declared := npmAppDeclared(packages)
	installPaths := make([]string, 0, len(packages))
	for pkgPath := range packages {
		installPaths = append(installPaths, pkgPath)
	}
	sort.Strings(installPaths)
	var out []models.Component
	for _, pkgPath := range installPaths {
		pkg := packages[pkgPath]
		if pkgPath == "" {
			continue
		}
		name := npmPackageName(pkgPath)
		if name == "" || pkg.Version == "" {
			continue
		}
		// The install path names what code imports; an alias entry records the
		// real package, which is what advisories are about.
		installed := name
		name = pkg.realName(installed)
		// npm's own "dev" flag is authoritative: it is set only when every
		// path to this copy runs through devDependencies. The manifest is not
		// consulted, since a package declared as a devDependency can also be
		// pulled in by a production dependency, and is then in production.
		scope := models.ScopeProd
		if pkg.Dev {
			scope = models.ScopeDev
		}
		// Only a copy app code can resolve (node_modules/<name> at the root or
		// in a workspace) is the direct dependency; nested copies under other
		// packages are theirs.
		direct := (deps.Prod[installed] || deps.Dev[installed]) && models.AppResolvable(pkgPath)
		chain := append([]string(nil), paths[installed]...)
		if len(chain) == 0 {
			chain = []string{name}
		}
		chain[len(chain)-1] = name
		out = append(out, models.Component{
			Name:            name,
			ImportNames:     importNames(name, installed),
			Version:         pkg.Version,
			PURL:            purl.NPM(name, pkg.Version),
			Scope:           scope,
			ScopeExact:      true,
			Direct:          direct,
			Path:            chain,
			Manifest:        manifestPath,
			PathConfidence:  PathConfidenceExact,
			InstallPath:     pkgPath,
			Dependents:      dependents[pkgPath],
			DependentsKnown: true,
			DeclaredByApp:   declared[pkgPath] || direct,
			Bins:            pkg.bins(name),
			InstallScript:   pkg.HasInstallScript,
		})
	}
	return out, nil
}

// npmDependents maps each installed copy (by lockfile install path) to the
// sorted names of third-party packages that load that exact copy, following
// Node's resolution: a package at P requiring N gets the nearest
// P/node_modules/N, then each ancestor's node_modules/N. The root project and
// workspace packages are app code and are not listed.
func npmDependents(packages map[string]npmLockPackage) map[string][]string {
	out := map[string][]string{}
	for pkgPath, pkg := range packages {
		if !strings.Contains(pkgPath, "node_modules/") {
			continue // root or workspace: app code, analyzed directly
		}
		parent := pkg.realName(npmPackageName(pkgPath))
		names := make([]string, 0, len(pkg.Dependencies)+len(pkg.OptionalDependencies)+len(pkg.PeerDependencies))
		for child := range pkg.Dependencies {
			names = append(names, child)
		}
		for child := range pkg.OptionalDependencies {
			names = append(names, child)
		}
		for child := range pkg.PeerDependencies {
			names = append(names, child)
		}
		for child := range pkg.PeerDependenciesMeta {
			names = append(names, child)
		}
		for _, child := range names {
			target := npmResolveFrom(packages, pkgPath, child)
			if target != "" && target != pkgPath {
				out[target] = appendUnique(out[target], parent)
			}
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

// npmResolveFrom returns the install path Node would load for name when
// required from the package installed at from ("" for the root project).
func npmResolveFrom(packages map[string]npmLockPackage, from, name string) string {
	dir := from
	for {
		cand := "node_modules/" + name
		if dir != "" {
			cand = dir + "/" + cand
		}
		if _, ok := packages[cand]; ok {
			return cand
		}
		if dir == "" {
			return ""
		}
		// Step out of the current package: "a/node_modules/b" -> "a"; a
		// top-level or workspace package falls back to the root.
		if i := strings.LastIndex(dir, "/node_modules/"); i >= 0 {
			dir = dir[:i]
		} else {
			dir = ""
		}
	}
}

func npmDependencyPaths(packages map[string]npmLockPackage, deps ManifestDeps) map[string][]string {
	children := map[string][]string{}
	for pkgPath, pkg := range packages {
		if pkgPath == "" || pkg.Version == "" {
			continue
		}
		parent := npmPackageName(pkgPath)
		for child := range pkg.Dependencies {
			children[parent] = appendUnique(children[parent], child)
		}
	}

	direct := map[string]bool{}
	for k := range deps.Prod {
		direct[k] = true
	}
	for k := range deps.Dev {
		direct[k] = true
	}

	// Breadth first with sorted children: the shortest chain wins, and equal
	// lengths break lexicographically, whatever the map iteration order.
	paths := map[string][]string{}
	var queue []string
	visit := func(names []string, chain []string) {
		sort.Strings(names)
		for _, n := range names {
			if paths[n] == nil {
				paths[n] = append(append([]string(nil), chain...), n)
				queue = append(queue, n)
			}
		}
	}
	roots := make([]string, 0, len(direct))
	for name := range direct {
		roots = append(roots, name)
	}
	visit(roots, nil)
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		visit(children[n], paths[n])
	}
	return paths
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func parseNPMLegacy(manifestPath string, rootDeps map[string]npmLockDep, deps ManifestDeps) ([]models.Component, error) {
	var out []models.Component
	var walk func(name string, dep npmLockDep, inheritedDev bool, chain []string)
	walk = func(name string, dep npmLockDep, inheritedDev bool, chain []string) {
		if dep.Version == "" {
			return
		}
		// npm v1 records "dev" per entry; a copy nested under a dev-only
		// package is loaded only by it. The manifest is not consulted (see
		// parseNPMPackages).
		scope := models.ScopeProd
		if dep.Dev || inheritedDev {
			scope = models.ScopeDev
		}
		direct := deps.Prod[name] || deps.Dev[name]
		installed, version := name, dep.Version
		if real, v, ok := aliasTarget(version); ok {
			name, version = real, v // "npm:lodash@4.17.15"
		}
		path := append(append([]string(nil), chain...), name)
		out = append(out, models.Component{
			Name:           name,
			ImportNames:    importNames(name, installed),
			Version:        version,
			PURL:           purl.NPM(name, version),
			Scope:          scope,
			ScopeExact:     true,
			Direct:         direct,
			Path:           path,
			Manifest:       manifestPath,
			PathConfidence: PathConfidenceExact,
		})
		for childName, childDep := range dep.Dependencies {
			walk(childName, childDep, scope == models.ScopeDev, path)
		}
	}
	for name, dep := range rootDeps {
		walk(name, dep, false, nil)
	}
	return out, nil
}

func npmPackageName(pkgPath string) string {
	pkgPath = strings.TrimPrefix(pkgPath, "node_modules/")
	if strings.Contains(pkgPath, "node_modules/") {
		idx := strings.LastIndex(pkgPath, "node_modules/")
		pkgPath = pkgPath[idx+len("node_modules/"):]
	}
	if strings.HasPrefix(pkgPath, "@") {
		parts := strings.SplitN(pkgPath, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	}
	parts := strings.SplitN(pkgPath, "/", 2)
	return parts[0]
}

func keys(m map[string]string) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
