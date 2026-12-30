package reach

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// ScriptSite is one npm script in a project package.json.
type ScriptSite struct {
	Site
	Name    string // script name ("test", "dev")
	Command string // the shell command it runs
}

// indexScripts records the "scripts" of a package.json. A package that is
// only ever run as a command (vitest, next, esbuild, glob) is never imported,
// so without this it would look unused.
func (idx *Index) indexScripts(rel string, data []byte) {
	var pj struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(data, &pj) != nil || len(pj.Scripts) == 0 {
		return
	}
	lines := strings.Split(string(data), "\n")
	idx.lines[rel] = lines
	names := make([]string, 0, len(pj.Scripts))
	for n := range pj.Scripts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := ScriptSite{Site: Site{File: rel}, Name: n, Command: pj.Scripts[n]}
		key, _ := json.Marshal(n)
		for i, l := range lines {
			if strings.Contains(l, string(key)+":") || strings.Contains(l, string(key)+" :") {
				s.Line = i + 1
				s.Column = strings.Index(l, string(key)) + 1
				break
			}
		}
		idx.scripts = append(idx.scripts, s)
	}
}

// scriptsRunning returns the scripts whose command runs the command name,
// directly (`vitest run`), through a runner (`npx vitest`, `pnpm exec
// vitest`) or by path (`node_modules/.bin/vitest`). Matching is by word, so
// it over-matches (`echo vitest`) rather than miss a use.
func (idx *Index) scriptsRunning(name string) []ScriptSite {
	if name == "" {
		return nil
	}
	re := commandWord(name)
	var out []ScriptSite
	for _, s := range idx.scripts {
		if re.MatchString(s.Command) {
			out = append(out, s)
		}
	}
	return out
}

func commandWord(name string) *regexp.Regexp {
	return regexp.MustCompile(`(^|[\s;&|()'"=/` + "`" + `])` + regexp.QuoteMeta(name) + `($|[\s;&|()'"` + "`" + `])`)
}
