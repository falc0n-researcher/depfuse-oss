package lockfile

import (
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// yarnEntry is one resolved package in yarn.lock: the descriptors that
// resolve to it and its own dependencies by descriptor.
type yarnEntry struct {
	descriptors []string
	name        string
	version     string
	deps        map[string]string // name -> range, as written in the entry
	optional    map[string]bool
	bins        []string
	soft        bool // berry workspace or portal: app code, not a package
}

// ParseYarn parses yarn.lock (v1 or berry) for one manifest.
func ParseYarn(manifestPath string, deps ManifestDeps, lockPath string) ([]models.Component, error) {
	return ParseYarnWorkspace(manifestPath, []string{manifestPath}, deps, lockPath)
}

// ParseYarnWorkspace parses yarn.lock for a project and its workspaces into
// one component per installed name@version. Each manifest's declared ranges
// are looked up in the lockfile and followed through the resolved entries, so
// scope, direct and dependents come from the dependency graph.
func ParseYarnWorkspace(primary string, manifests []string, deps ManifestDeps, lockPath string) ([]models.Component, error) {
	data, err := safefile.Read(lockPath, safefile.MaxLockfile)
	if err != nil {
		return nil, err
	}
	content := string(data)
	berry := isYarnBerryLock(content)
	var entries []yarnEntry
	if berry {
		if entries, err = parseYarnBerryEntries(data); err != nil {
			return nil, err
		}
	} else {
		entries = parseYarnV1Entries(content)
	}

	g := newDepGraph()
	g.scriptsKnown = false // yarn.lock does not record install scripts
	g.nested = func(name, _, parent string) string {
		if parent == "" {
			return ""
		}
		return "node_modules/" + parent + "/node_modules/" + name
	}
	byDesc := map[string]string{} // descriptor -> node id ("" for app code)
	for _, e := range entries {
		id := ""
		if !e.soft {
			if e.name == "" || e.version == "" {
				continue
			}
			n := g.node(e.name, e.version)
			n.bins = mergeSorted(n.bins, e.bins)
			id = nodeID(e.name, e.version)
		}
		for _, d := range e.descriptors {
			byDesc[d] = id
		}
	}
	lookup := func(name, spec string) (string, bool) {
		for _, d := range yarnDescriptors(name, spec, berry) {
			if id, ok := byDesc[d]; ok {
				return id, true
			}
		}
		return "", false
	}
	for _, e := range entries {
		if e.soft || e.name == "" || e.version == "" {
			continue
		}
		from := nodeID(e.name, e.version)
		names := make([]string, 0, len(e.deps))
		for k := range e.deps {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, dep := range names {
			to, ok := lookup(dep, e.deps[dep])
			switch {
			case ok:
				g.edge(from, to)
			case e.optional[dep]:
				// left out for this platform
			default:
				g.complete = false
			}
		}
	}

	roots, workspaces, err := loadManifestRoots(manifests)
	if err != nil {
		return nil, err
	}
	for _, r := range roots {
		id, ok := lookup(r.name, r.spec)
		switch {
		case ok && id != "":
			g.roots = append(g.roots, depRoot{id, r.dev, r.name})
		case ok, workspaces[r.name], isLocalSpec(r.spec):
			// another workspace package or a local path: app code
		default:
			g.complete = false
		}
	}
	return g.components(primary, deps), nil
}

// yarnDescriptors lists the lockfile keys a dependency on name@spec may be
// recorded under. Berry adds the npm: protocol to bare ranges.
func yarnDescriptors(name, spec string, berry bool) []string {
	out := []string{name + "@" + spec}
	if berry && !strings.Contains(strings.SplitN(spec, "@", 2)[0], ":") {
		out = append(out, name+"@npm:"+spec)
	}
	return out
}

func isLocalSpec(spec string) bool {
	for _, p := range []string{"workspace:", "link:", "file:", "portal:"} {
		if strings.HasPrefix(spec, p) {
			return true
		}
	}
	return false
}

// parseYarnV1Entries reads the yarn v1 lockfile format.
func parseYarnV1Entries(content string) []yarnEntry {
	var out []yarnEntry
	var cur *yarnEntry
	section := ""
	flush := func() {
		if cur != nil {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent == 0 && strings.HasSuffix(trimmed, ":"):
			flush()
			cur = &yarnEntry{deps: map[string]string{}, optional: map[string]bool{}}
			for _, d := range strings.Split(strings.TrimSuffix(trimmed, ":"), ",") {
				d = strings.Trim(strings.TrimSpace(d), `"'`)
				if d == "" {
					continue
				}
				cur.descriptors = append(cur.descriptors, d)
				if cur.name == "" {
					cur.name, _ = splitDescriptor(d)
				}
			}
			section = ""
		case cur == nil:
		case indent == 2 && strings.HasSuffix(trimmed, ":"):
			section = strings.TrimSuffix(trimmed, ":")
		case indent == 2:
			section = ""
			k, v := yarnV1Field(trimmed)
			if k == "version" {
				cur.version = v
			}
		case indent >= 4 && (section == "dependencies" || section == "optionalDependencies"):
			k, v := yarnV1Field(trimmed)
			if k != "" {
				cur.deps[k] = v
				if section == "optionalDependencies" {
					cur.optional[k] = true
				}
			}
		}
	}
	flush()
	return out
}

// yarnV1Field splits `key "value"` or `"@scope/key" value`.
func yarnV1Field(s string) (key, value string) {
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			key, value = s[1:end+1], s[end+2:]
		}
	} else if i := strings.IndexAny(s, " \t"); i > 0 {
		key, value = s[:i], s[i:]
	}
	return key, strings.Trim(strings.TrimSpace(value), `"'`)
}

type berryEntry struct {
	Version          string                     `yaml:"version"`
	Resolution       string                     `yaml:"resolution"`
	Dependencies     map[string]string          `yaml:"dependencies"`
	DependenciesMeta map[string]map[string]bool `yaml:"dependenciesMeta"`
	Bin              map[string]string          `yaml:"bin"`
	LinkType         string                     `yaml:"linkType"`
}

// parseYarnBerryEntries reads a yarn 2+ lockfile, which is YAML.
func parseYarnBerryEntries(data []byte) ([]yarnEntry, error) {
	var raw map[string]berryEntry
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []yarnEntry
	for _, k := range keys {
		if k == "__metadata" {
			continue
		}
		b := raw[k]
		e := yarnEntry{version: b.Version, deps: b.Dependencies, optional: map[string]bool{}, soft: b.LinkType == "soft"}
		for _, d := range strings.Split(k, ",") {
			if d = strings.TrimSpace(d); d != "" {
				e.descriptors = append(e.descriptors, d)
			}
		}
		res := b.Resolution
		if res == "" && len(e.descriptors) > 0 {
			res = e.descriptors[0]
		}
		e.name, _ = splitDescriptor(res)
		for dep, meta := range b.DependenciesMeta {
			if meta["optional"] {
				e.optional[dep] = true
			}
		}
		for cmd := range b.Bin {
			e.bins = append(e.bins, cmd)
		}
		sort.Strings(e.bins)
		out = append(out, e)
	}
	return out, nil
}

func mergeSorted(a, b []string) []string {
	for _, x := range b {
		a = appendUnique(a, x)
	}
	sort.Strings(a)
	return a
}
