package lockfile

import (
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// pnpmRef is an importer's dependency: {specifier, version} in lockfile 6
// and 9, a bare version in lockfile 5.
type pnpmRef struct{ Version string }

func (r *pnpmRef) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		r.Version = n.Value
		return nil
	}
	var o struct {
		Version string `yaml:"version"`
	}
	err := n.Decode(&o)
	r.Version = o.Version
	return err
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmRef `yaml:"dependencies"`
	DevDependencies      map[string]pnpmRef `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmRef `yaml:"optionalDependencies"`
}

type pnpmPackage struct {
	Name                 string            `yaml:"name"`
	Version              string            `yaml:"version"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	HasBin               bool              `yaml:"hasBin"`
	RequiresBuild        bool              `yaml:"requiresBuild"`
}

type pnpmLockfile struct {
	LockfileVersion yaml.Node               `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	pnpmImporter    `yaml:",inline"`
	Packages        map[string]pnpmPackage `yaml:"packages"`
	Snapshots       map[string]pnpmPackage `yaml:"snapshots"`
}

// ParsePNPM parses pnpm-lock.yaml (lockfile 5, 6 and 9) into one component
// per installed name@version, with scope, direct and dependents taken from
// the lockfile's importer records and resolved dependency edges.
func ParsePNPM(manifestPath string, deps ManifestDeps, lockPath string) ([]models.Component, error) {
	data, err := safefile.Read(lockPath, safefile.MaxLockfile)
	if err != nil {
		return nil, err
	}
	var lock pnpmLockfile
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	v5 := strings.HasPrefix(strings.Trim(lock.LockfileVersion.Value, `'"`), "5")
	g := newDepGraph()
	// pnpm 5 and 6 record requiresBuild; pnpm 9 dropped it.
	g.scriptsKnown = len(lock.Snapshots) == 0
	g.nested = func(name, version, _ string) string {
		return "node_modules/.pnpm/" + strings.ReplaceAll(name, "/", "+") + "@" + version + "/node_modules/" + name
	}

	keyID := map[string]string{} // lockfile key without peer suffix -> node id
	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := lock.Packages[k]
		name, version := pnpmKey(k, v5)
		if p.Name != "" {
			name = p.Name
		}
		if p.Version != "" && (version == "" || !looksLikeVersion(version)) {
			version = p.Version
		}
		if name == "" || version == "" {
			continue
		}
		n := g.node(name, version)
		n.hasBin = n.hasBin || p.HasBin
		n.installScript = n.installScript || p.RequiresBuild
		keyID[pnpmBareKey(k)] = nodeID(name, version)
	}

	resolve := func(dep, ref string) (id string, ok bool) {
		v := ref
		if i := strings.Index(v, "("); i > 0 {
			v = v[:i]
		}
		for _, p := range []string{"link:", "workspace:"} {
			if strings.HasPrefix(v, p) {
				return "", true // another workspace package: app code
			}
		}
		for _, cand := range []string{pnpmBareKey(v), pnpmBareKey(dep + "@" + v), pnpmBareKey("/" + dep + "/" + v)} {
			if id, ok := keyID[cand]; ok {
				return id, true
			}
		}
		if v5 {
			if i := strings.Index(v, "_"); i > 0 {
				v = v[:i]
			}
		}
		id = nodeID(dep, v)
		if strings.HasPrefix(v, "/") || (strings.Contains(v, "@") && !looksLikeVersion(v)) {
			n, ver := pnpmKey(v, v5)
			id = nodeID(n, ver)
		}
		_, ok = g.nodes[id]
		return id, ok
	}

	entries := lock.Packages
	if len(lock.Snapshots) > 0 {
		entries = lock.Snapshots
	}
	ekeys := make([]string, 0, len(entries))
	for k := range entries {
		ekeys = append(ekeys, k)
	}
	sort.Strings(ekeys)
	for _, k := range ekeys {
		from, ok := keyID[pnpmBareKey(k)]
		if !ok {
			name, version := pnpmKey(k, v5)
			from = nodeID(name, version)
			if g.nodes[from] == nil {
				g.complete = false
				continue
			}
		}
		p := entries[k]
		for i, set := range []map[string]string{p.Dependencies, p.OptionalDependencies} {
			for dep, ref := range set {
				to, ok := resolve(dep, ref)
				switch {
				case !ok && i == 1:
					// pnpm leaves out optional packages for other platforms.
				case !ok:
					g.complete = false
				default:
					g.edge(from, to)
				}
			}
		}
	}

	importers := lock.Importers
	if len(importers) == 0 && (len(lock.Dependencies)+len(lock.DevDependencies)+len(lock.OptionalDependencies)) > 0 {
		importers = map[string]pnpmImporter{".": lock.pnpmImporter}
	}
	for _, imp := range importers {
		for _, set := range []struct {
			refs map[string]pnpmRef
			dev  bool
		}{{imp.Dependencies, false}, {imp.OptionalDependencies, false}, {imp.DevDependencies, true}} {
			for dep, ref := range set.refs {
				id, ok := resolve(dep, ref.Version)
				if !ok {
					g.complete = false
					continue
				}
				if id != "" {
					g.roots = append(g.roots, depRoot{id, set.dev, dep})
				}
			}
		}
	}
	return g.components(manifestPath, deps), nil
}

// pnpmBareKey normalizes a packages/snapshots key: no leading slash, no peer
// suffix.
func pnpmBareKey(k string) string {
	k = strings.TrimPrefix(k, "/")
	if i := strings.Index(k, "("); i > 0 {
		k = k[:i]
	}
	return k
}

// pnpmKey splits a key into name and version: "name@1.0.0" (lockfile 6, 9)
// or "/name/1.0.0_peer" (lockfile 5).
func pnpmKey(k string, v5 bool) (name, version string) {
	k = pnpmBareKey(k)
	if v5 {
		parts := strings.Split(k, "/")
		if strings.HasPrefix(k, "@") && len(parts) >= 3 {
			name, version = parts[0]+"/"+parts[1], parts[2]
		} else if len(parts) >= 2 {
			name, version = parts[0], parts[1]
		}
		if i := strings.Index(version, "_"); i > 0 {
			version = version[:i]
		}
		return name, version
	}
	at := strings.LastIndex(k, "@")
	if at <= 0 {
		return "", ""
	}
	return k[:at], k[at+1:]
}

func looksLikeVersion(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9'
}
