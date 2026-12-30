package reach

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// The "loaded" level (L1) finds installed packages that nothing can load: no
// file imports, names or runs them, and every package that depends on them is
// itself unloaded. Their code never runs, on servers, developer machines or
// CI, so a finding on them is not reached whatever its exploit evidence.
//
// A package counts as loaded when any of these hold, and so does everything
// it depends on (dependencies, optional and peer, by name across copies):
//   - the project or a workspace declares it and any file imports it, or
//     names it or a plugin shorthand of it anywhere (source, configs, docs,
//     npm scripts, CI workflows, Dockerfiles);
//   - one of its commands appears anywhere;
//   - it runs an install script;
//   - nothing declares or depends on it (npm left it for a reason unknown).
//
// The claim is made only for npm lockfile v2/v3 copies (dependents known),
// and not at all when a file could not be read.

// usageWords returns every word the project could use to load a package.
func (a *Analyzer) usageWords() (map[string]bool, error) {
	a.wordsOnce.Do(func() {
		idx := a.Index
		words := make(map[string]bool, len(idx.corpus)+1024)
		for w := range idx.corpus {
			words[w] = true
		}
		for f, lines := range idx.lines {
			if filepath.Base(f) == "package.json" {
				continue // its sanitized text is in the corpus
			}
			addTokens(words, strings.Join(lines, "\n"))
		}
		for _, t := range idx.unparsed {
			addTokens(words, t)
		}
		for _, t := range idx.configs {
			addTokens(words, t)
		}
		for f := range idx.Failed {
			t, err := a.rawText(f)
			if err != nil {
				a.wordsErr = fmt.Errorf("%s: %w", f, err)
				return
			}
			addTokens(words, t)
		}
		for _, p := range idx.corpusLarge {
			data, err := safefile.Read(p, maxRawBytes)
			if err != nil || len(data) > maxRawBytes {
				a.wordsErr = fmt.Errorf("%s: cannot read", p)
				return
			}
			addTokens(words, string(data))
		}
		a.words = words
	})
	return a.words, a.wordsErr
}

// used reports why the project uses c directly, or "" when nothing does.
func (a *Analyzer) used(c models.Component, words map[string]bool) string {
	for _, n := range c.InstalledAs() {
		if len(a.Index.imports[n]) > 0 {
			return "imported"
		}
	}
	if autoLoaded(c.Name) {
		return "auto-loaded"
	}
	for _, n := range append([]string{c.Name}, c.ImportNames...) {
		for _, w := range packageWords(n) {
			if words[w] {
				return "named"
			}
		}
	}
	for _, b := range c.Bins {
		if words[b] {
			return "command"
		}
	}
	return ""
}

// LoadedSet computes which package names can be loaded, per manifest. ok is
// false when the corpus is incomplete; then nothing may be claimed.
func (a *Analyzer) LoadedSet(components []models.Component) (loaded map[string]map[string]bool, ok bool) {
	if len(a.Index.outside) > 0 {
		return nil, false // code we cannot see may load anything
	}
	words, err := a.usageWords()
	if err != nil {
		return nil, false
	}
	byManifest := map[string][]models.Component{}
	for _, c := range components {
		byManifest[c.Manifest] = append(byManifest[c.Manifest], c)
	}
	loaded = map[string]map[string]bool{}
	for m, comps := range byManifest {
		set := map[string]bool{}
		for _, c := range comps {
			switch {
			case !c.DependentsKnown, c.InstallScript, c.LoadInfoMissing:
				set[c.Name] = true
			case c.DeclaredByApp:
				if a.used(c, words) != "" {
					set[c.Name] = true
				}
			case len(c.Dependents) == 0:
				set[c.Name] = true
			}
		}
		for changed := true; changed; {
			changed = false
			for _, c := range comps {
				if set[c.Name] {
					continue
				}
				for _, d := range c.Dependents {
					if set[d] {
						set[c.Name] = true
						changed = true
						break
					}
				}
			}
		}
		loaded[m] = set
	}
	return loaded, true
}

// NotLoadedReason explains why c is never loaded: the packages the project
// declares that pull it in, none of which is used.
func NotLoadedReason(c models.Component, byName map[string][]models.Component) string {
	pkg := c.Name + "@" + c.Version
	if c.DeclaredByApp {
		cmd := ""
		if len(c.Bins) > 0 {
			cmd = ", runs its " + listShortWords(c.Bins) + " command"
		}
		return fmt.Sprintf("Not loaded: the project declares %s, but no file imports it, names it%s, and no other package that is loaded depends on it.", pkg, cmd)
	}
	var roots []string
	for _, n := range Ancestors(c, byName) {
		for _, x := range byName[n] {
			if x.DeclaredByApp {
				roots = append(roots, n)
				break
			}
		}
	}
	sort.Strings(roots)
	via := "packages nothing uses"
	if len(roots) > 0 {
		via = listShortWords(roots) + ", which nothing imports, names or runs"
	}
	return fmt.Sprintf("Not loaded: %s is installed only for %s, so its code never runs.", pkg, via)
}

func listShortWords(list []string) string {
	if len(list) <= 3 {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(list[:3], ", "), len(list)-3)
}
