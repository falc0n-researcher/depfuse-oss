package lockfile

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

type bunLock struct {
	Workspaces map[string]bunWorkspace    `json:"workspaces"`
	Packages   map[string]json.RawMessage `json:"packages"`
}

type bunWorkspace struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type bunPackageMeta struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Bin                  json.RawMessage   `json:"bin"`
}

// ParseBun parses bun.lock (text JSONC lockfile). Package keys are install
// paths ("express", "express/qs" for a copy nested under express), and each
// entry lists its dependencies, so the graph resolves like Node does: from
// the nearest enclosing install path outward.
func ParseBun(manifestPath string, deps ManifestDeps, lockPath string) ([]models.Component, error) {
	data, err := safefile.Read(lockPath, safefile.MaxLockfile)
	if err != nil {
		return nil, err
	}
	data = jsoncToJSON(data)

	var lock bunLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	g := newDepGraph()
	g.scriptsKnown = false           // bun.lock does not record install scripts
	installAt := map[string]string{} // install path -> node id ("" for workspace)
	installPath := map[string]string{}
	metas := map[string]bunPackageMeta{}
	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		raw := lock.Packages[key]
		var arr []json.RawMessage
		var name, version string
		var meta bunPackageMeta
		if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
			var ident string
			_ = json.Unmarshal(arr[0], &ident)
			if at := strings.LastIndex(ident, "@"); at > 0 {
				name, version = ident[:at], ident[at+1:]
			}
			for _, x := range arr[1:] {
				if len(x) > 0 && x[0] == '{' {
					_ = json.Unmarshal(x, &meta)
					break
				}
			}
		} else if json.Unmarshal(raw, &meta) == nil {
			name, version = meta.Name, meta.Version
			if name == "" {
				name = key
			}
		}
		if strings.HasPrefix(version, "workspace:") || strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "file:") {
			installAt[key] = ""
			continue
		}
		if name == "" || version == "" {
			continue
		}
		if kn, kv := parseBunPackageKey(key); kn == name && kv == version {
			// an older bun.lock keyed by name@version: no install path
			key = name
		}
		n := g.node(name, version)
		n.bins = mergeSorted(n.bins, npmLockPackage{Bin: meta.Bin}.bins(name))
		id := nodeID(name, version)
		if _, ok := installAt[key]; !ok {
			installAt[key] = id
			metas[key] = meta
		}
		if _, ok := installPath[id]; !ok {
			installPath[id] = "node_modules/" + strings.Join(bunPathNames(key), "/node_modules/")
		}
	}
	g.installed = func(name, version string) string { return installPath[nodeID(name, version)] }

	// resolveFrom finds what a package installed at from loads for dep.
	resolveFrom := func(from, dep string) (string, bool) {
		names := bunPathNames(from)
		for i := len(names); i >= 0; i-- {
			cand := dep
			if i > 0 {
				cand = strings.Join(names[:i], "/") + "/" + dep
			}
			if id, ok := installAt[cand]; ok {
				return id, true
			}
		}
		return "", false
	}
	for _, key := range keys {
		id, ok := installAt[key]
		if !ok || id == "" {
			continue
		}
		m := metas[key]
		for i, set := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
			for dep := range set {
				to, ok := resolveFrom(key, dep)
				switch {
				case ok:
					g.edge(id, to)
				case i == 0:
					g.complete = false
				}
			}
		}
	}
	for wsPath, ws := range lock.Workspaces {
		from := ""
		if wsPath != "" && ws.Name != "" {
			from = ws.Name
		}
		for _, set := range []struct {
			deps map[string]string
			dev  bool
		}{{ws.Dependencies, false}, {ws.OptionalDependencies, false}, {ws.DevDependencies, true}} {
			for dep := range set.deps {
				id, ok := resolveFrom(from, dep)
				switch {
				case ok && id != "":
					g.roots = append(g.roots, depRoot{id, set.dev, dep})
				case ok:
				default:
					g.complete = false
				}
			}
		}
	}
	return g.components(manifestPath, deps), nil
}

// bunPathNames splits an install path key into package names
// ("@a/b/c" -> ["@a/b", "c"]).
func bunPathNames(key string) []string {
	if key == "" {
		return nil
	}
	parts := strings.Split(key, "/")
	var out []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			out = append(out, parts[i]+"/"+parts[i+1])
			i++
			continue
		}
		out = append(out, parts[i])
	}
	return out
}

// jsoncToJSON turns Bun's text lockfile (JSONC: comments and trailing commas)
// into strict JSON. Both are removed only outside string literals, so values
// are never altered.
func jsoncToJSON(data []byte) []byte {
	return stripTrailingCommas(stripJSONComments(data))
}

// stripJSONComments removes // and /* */ comments outside string literals.
func stripJSONComments(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			i++ // the closing slash
		default:
			out = append(out, c)
		}
	}
	return out
}

// stripTrailingCommas drops a comma that only whitespace separates from a
// closing brace or bracket. Input must already be free of comments.
func stripTrailingCommas(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
		}
		if c == ',' {
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func parseBunPackageKey(key string) (name, version string) {
	if strings.HasPrefix(key, "@") {
		rest := key[1:]
		slash := strings.Index(rest, "/")
		if slash < 0 {
			return "", ""
		}
		scope := rest[:slash]
		rest = rest[slash+1:]
		at := strings.LastIndex(rest, "@")
		if at <= 0 {
			return "", ""
		}
		return "@" + scope + "/" + rest[:at], rest[at+1:]
	}
	at := strings.LastIndex(key, "@")
	if at <= 0 {
		return "", ""
	}
	return key[:at], key[at+1:]
}
