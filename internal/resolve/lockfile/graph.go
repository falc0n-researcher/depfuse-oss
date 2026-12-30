package lockfile

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/purl"
	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// depGraph is a lockfile's resolved dependency graph with one node per
// name@version. pnpm and yarn record which exact version every dependency
// edge resolves to, so production scope, direct dependencies and the packages
// that load each copy follow from the graph rather than from the manifest.
type depGraph struct {
	nodes map[string]*depNode // name@version
	roots []depRoot
	// complete is false when a root or an edge could not be resolved; then
	// scope and dependents are not exact.
	complete bool
	// scriptsKnown is true when the lockfile records which packages run an
	// install script (pnpm 5/6 requiresBuild). Otherwise every package may
	// run code at install, and none can be called unused.
	scriptsKnown bool
	// nested is the install path of a copy that app code cannot import,
	// because the app declares another version of the same package.
	nested func(name, version, parent string) string
	// installed is the recorded install path of each copy, when the
	// lockfile has one (bun).
	installed func(name, version string) string
}

type depNode struct {
	name, version string
	deps          map[string]bool
	hasBin        bool
	bins          []string
	installScript bool
}

type depRoot struct {
	id  string
	dev bool
	as  string // name the project declares it under
}

func newDepGraph() *depGraph {
	return &depGraph{nodes: map[string]*depNode{}, complete: true}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func nodeID(name, version string) string { return name + "@" + version }

func (g *depGraph) node(name, version string) *depNode {
	id := nodeID(name, version)
	n, ok := g.nodes[id]
	if !ok {
		n = &depNode{name: name, version: version, deps: map[string]bool{}}
		g.nodes[id] = n
	}
	return n
}

func (g *depGraph) edge(from, to string) {
	if n := g.nodes[from]; n != nil && to != "" && to != from {
		n.deps[to] = true
	}
}

func (g *depGraph) reach(dev *bool) map[string]bool {
	seen := map[string]bool{}
	var stack []string
	for _, r := range g.roots {
		if dev == nil || r.dev == *dev {
			stack = append(stack, r.id)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] || g.nodes[id] == nil {
			continue
		}
		seen[id] = true
		for c := range g.nodes[id].deps {
			stack = append(stack, c)
		}
	}
	return seen
}

// paths returns the shortest chain of names from a root to each node, with
// ties broken by sorted order so the result is deterministic.
func (g *depGraph) paths() map[string][]string {
	out := map[string][]string{}
	roots := make([]string, 0, len(g.roots))
	for _, r := range g.roots {
		roots = append(roots, r.id)
	}
	sort.Strings(roots)
	var queue []string
	for _, id := range roots {
		if n := g.nodes[id]; n != nil && out[id] == nil {
			out[id] = []string{n.name}
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		kids := make([]string, 0, len(g.nodes[id].deps))
		for c := range g.nodes[id].deps {
			kids = append(kids, c)
		}
		sort.Strings(kids)
		for _, c := range kids {
			if out[c] != nil || g.nodes[c] == nil {
				continue
			}
			out[c] = append(append([]string(nil), out[id]...), g.nodes[c].name)
			queue = append(queue, c)
		}
	}
	return out
}

// components turns the graph into components. With no roots at all (a
// lockfile without importer records) it falls back to the manifest for scope
// and direct, as an unranked list.
func (g *depGraph) components(manifestPath string, deps ManifestDeps) []models.Component {
	if len(g.roots) == 0 {
		g.complete = false
	}
	no := false
	prod, all := g.reach(&no), g.reach(nil)
	paths := g.paths()
	declared := map[string]bool{}
	declaredName := map[string]bool{}
	installedAs := map[string][]string{}
	for _, r := range g.roots {
		if n := g.nodes[r.id]; n != nil {
			declared[r.id] = true
			declaredName[r.as] = true
			if !contains(installedAs[r.id], r.as) {
				installedAs[r.id] = append(installedAs[r.id], r.as)
			}
		}
	}
	parents := map[string][]string{}
	for _, n := range g.nodes {
		for c := range n.deps {
			if g.nodes[c] != nil {
				parents[c] = appendUnique(parents[c], n.name)
			}
		}
	}
	ids := make([]string, 0, len(g.nodes))
	for id := range g.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out := make([]models.Component, 0, len(ids))
	for _, id := range ids {
		n := g.nodes[id]
		sort.Strings(parents[id])
		c := models.Component{
			Name:           n.name,
			ImportNames:    importNames(n.name, installedAs[id]...),
			Version:        n.version,
			PURL:           purl.NPM(n.name, n.version),
			Scope:          models.ScopeProd,
			Manifest:       manifestPath,
			Path:           paths[id],
			PathConfidence: PathConfidenceExact,
			Bins:           n.bins,
			InstallScript:  n.installScript,
		}
		switch {
		case len(g.roots) == 0:
			// No record of what the project declares: guess from the manifest.
			if deps.Dev[n.name] && !deps.Prod[n.name] {
				c.Scope = models.ScopeDev
			}
			c.Direct = deps.Prod[n.name] || deps.Dev[n.name]
		case all[id] && !prod[id]:
			c.Scope = models.ScopeDev
		}
		if len(g.roots) > 0 {
			c.Direct = declared[id]
			c.DeclaredByApp = declared[id]
			c.ScopeExact = g.complete && all[id]
			c.DependentsKnown = g.complete
			if c.DependentsKnown {
				c.Dependents = parents[id]
			}
			switch {
			case c.Direct:
				c.InstallPath = "node_modules/" + c.InstalledAs()[0]
			case g.installed != nil:
				c.InstallPath = g.installed(n.name, n.version)
			case declaredName[n.name] && g.nested != nil:
				parent := ""
				if len(parents[id]) > 0 {
					parent = parents[id][0]
				}
				c.InstallPath = g.nested(n.name, n.version, parent)
			}
		}
		if len(c.Path) == 0 || !g.complete {
			c.PathConfidence = PathConfidenceLow
			if len(c.Path) == 0 {
				c.Path = []string{n.name}
			}
		}
		c.LoadInfoMissing = !g.scriptsKnown || (c.DeclaredByApp && n.hasBin && len(n.bins) == 0)
		out = append(out, c)
	}
	return out
}

// manifestRoot is one dependency a package.json declares.
type manifestRoot struct {
	name, spec string
	dev        bool
}

// loadManifestRoots reads the declared dependencies of each manifest and the
// names of the workspace packages themselves (app code, not lockfile nodes).
func loadManifestRoots(manifests []string) (roots []manifestRoot, workspaces map[string]bool, err error) {
	workspaces = map[string]bool{}
	for _, p := range manifests {
		data, err := safefile.Read(p, safefile.MaxConfig)
		if err != nil {
			return nil, nil, err
		}
		var m struct {
			Name                 string            `json:"name"`
			Dependencies         map[string]string `json:"dependencies"`
			DevDependencies      map[string]string `json:"devDependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
		}
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, nil, err
		}
		if m.Name != "" {
			workspaces[m.Name] = true
		}
		for _, set := range []struct {
			deps map[string]string
			dev  bool
		}{{m.Dependencies, false}, {m.OptionalDependencies, false}, {m.DevDependencies, true}} {
			names := make([]string, 0, len(set.deps))
			for k := range set.deps {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				roots = append(roots, manifestRoot{k, set.deps[k], set.dev})
			}
		}
	}
	return roots, workspaces, nil
}

// splitDescriptor splits "name@spec" (scoped names keep their leading @).
// An npm alias ("alias@npm:real@^1") names the real package.
func splitDescriptor(desc string) (name, spec string) {
	i := strings.Index(desc[min(1, len(desc)):], "@")
	if i < 0 {
		return desc, ""
	}
	i++
	name, spec = desc[:i], desc[i+1:]
	if inner, ok := strings.CutPrefix(spec, "npm:"); ok {
		if j := strings.Index(inner[min(1, len(inner)):], "@"); j >= 0 {
			name = inner[:j+1]
		}
	}
	return name, spec
}
