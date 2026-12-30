package reach

import (
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// buildConfigPrefixes are config files of build, lint and test tools. They
// run on developer and CI machines and are not bundled into the app, so a
// development dependency they import does not ship. Configs a production
// server loads at runtime (next.config, nuxt.config) are not listed.
var buildConfigPrefixes = []string{
	"vite.config.", "vitest.config.", "vitest.workspace.", "vitest.setup.",
	"eslint.config.", ".eslintrc.", "prettier.config.", ".prettierrc.",
	"jest.config.", "jest.setup.", "babel.config.", ".babelrc.",
	"postcss.config.", "tailwind.config.", "webpack.config.", "rollup.config.",
	"esbuild.config.", "tsup.config.", "playwright.config.", "cypress.config.",
	"karma.conf.", "stylelint.config.", "commitlint.config.", "lint-staged.config.",
	"svelte.config.", "astro.config.", "docusaurus.config.", "setuptests.", "setup-tests.",
}

// shipsCode reports whether a file can end up in what the app ships: any
// source except tests, stories and build-tool configs. Unknown files count as
// shipping.
func shipsCode(file string) bool {
	if isTestFile(file) {
		return false
	}
	f := "/" + strings.ToLower(file)
	if strings.Contains(f, "/__test__/") || strings.Contains(f, "/__mocks__/") || strings.Contains(f, "/__fixtures__/") {
		return false
	}
	base := path.Base(f)
	if strings.Contains(base, ".stories.") || strings.Contains(base, "-test.") || strings.Contains(base, "_test.") {
		return false
	}
	for _, p := range buildConfigPrefixes {
		if strings.HasPrefix(base, p) {
			return false
		}
	}
	return true
}

// ShippedDevDependency checks a package npm marks as development-only against
// the app's source. Bundlers ship whatever the app imports, whichever section
// of package.json declares it (react kept in devDependencies is common), so
// the "not in production" claim holds only when no shipping file imports or
// names the package or any package that loads it. ancestors are the names of
// every package that loads comp, directly or through others.
//
// A project with no JavaScript or TypeScript source has nothing for a bundler
// to ship (a Go SDK that uses npm only for semantic-release). A shipping file
// that failed to parse is searched as text for the package names.
//
// It returns the files that block the claim. ok is false when the claim
// cannot be checked: a shipping file that failed to parse cannot be read.
func (a *Analyzer) ShippedDevDependency(comp models.Component, ancestors []string) (blockers []string, ok bool) {
	idx := a.Index.Scoped(a.Index.ProjectFor(comp.Manifest))
	seen := map[string]bool{}
	names := append(append([]string{comp.Name}, comp.ImportNames...), ancestors...)
	for f := range idx.Failed {
		if !shipsCode(f) {
			continue
		}
		text, err := a.rawText(f)
		if err != nil {
			return []string{f}, false
		}
		for _, name := range names {
			if namesPackage(text, name) {
				seen[f] = true
				blockers = append(blockers, f)
				break
			}
		}
	}
	for _, name := range names {
		for _, r := range idx.imports[name] {
			if shipsCode(r.File) && !seen[r.File] {
				seen[r.File] = true
				blockers = append(blockers, r.File)
			}
		}
		for _, f := range idx.mentionedUntraced(name, nil) {
			if shipsCode(f) && !seen[f] {
				seen[f] = true
				blockers = append(blockers, f)
			}
		}
	}
	sort.Strings(blockers)
	return blockers, true
}

// Ancestors returns the names of every package that loads one of the named
// install paths' packages, following npm's dependents edges upward. Names
// stand in for install paths, which over-approximates: more ancestors only
// means more chances to block a claim.
func Ancestors(comp models.Component, byName map[string][]models.Component) []string {
	seen := map[string]bool{comp.Name: true}
	queue := append([]string(nil), comp.Dependents...)
	var out []string
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
		for _, c := range byName[n] {
			queue = append(queue, c.Dependents...)
			for _, as := range c.ImportNames {
				if !seen[as] && byName[as] == nil {
					seen[as] = true
					out = append(out, as) // app code imports it by this name
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// maxRawBytes caps how much of an unparsed file is read for the text search.
const maxRawBytes = 64 << 20

// rawText reads a file the indexer could not parse, once per scan.
func (a *Analyzer) rawText(rel string) (string, error) {
	a.rawMu.Lock()
	defer a.rawMu.Unlock()
	if t, ok := a.raw[rel]; ok {
		return t, nil
	}
	f, err := os.Open(filepath.Join(a.Index.Root, filepath.FromSlash(rel)))
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRawBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxRawBytes {
		return "", errTooLarge
	}
	if a.raw == nil {
		a.raw = map[string]string{}
	}
	a.raw[rel] = string(data)
	return a.raw[rel], nil
}

// namesPackage reports whether text names pkg as a module specifier: quoted,
// or quoted with a subpath.
func namesPackage(text, pkg string) bool {
	for _, q := range []string{`"`, `'`, "`"} {
		if strings.Contains(text, q+pkg+q) || strings.Contains(text, q+pkg+"/") {
			return true
		}
	}
	return false
}
