// Package reach answers, per finding, whether the scanned application's own
// code reaches an advisory's vulnerable symbol (tier-2, function-level
// reachability).
//
// The analysis is static and conservative: it parses every JS/TS source file
// in the project with esbuild's parser, records each reference to an imported
// package or free global as a member path, and matches those paths against
// curated vulnerable-symbol data. Anything it cannot see — a file that fails
// to parse, a computed member access, a package binding passed around, code
// inside other dependencies — makes the result "potentially reachable", never
// "not reached". A false "not reached" is the dangerous error.
package reach

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/jsparse"
)

// MaxFileBytes caps the size of a source file the indexer parses. Larger files
// (usually generated bundles) are recorded as skipped, which keeps every
// package they mention potentially reachable.
const MaxFileBytes = 2 << 20

var sourceExts = map[string]bool{
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
}

// unparsedExts hold code the indexer cannot parse yet; a package mentioned in
// one is treated as potentially reachable.
var unparsedExts = map[string]bool{".vue": true, ".svelte": true, ".astro": true, ".html": true, ".htm": true}

// configFiles are workspace configs that load packages by path rather than by
// import (angular.json "scripts": ["node_modules/bootstrap/dist/js/..."]).
// They are kept as unparsed text for the "is the package mentioned" check.
// outputDirs usually hold build output, whose bundled vendor code would look
// like app code, so their files are not parsed. They can also hold committed
// build scripts (echarts' build/dev-fast.js requires esbuild), so their text
// is kept for the "is the package named anywhere" check.
var outputDirs = map[string]bool{"dist": true, "build": true, "out": true}

var configFiles = map[string]bool{"angular.json": true, ".angular-cli.json": true, "project.json": true, "workspace.json": true}

// skipDirs are dependency, VCS and build-output directories. Build output is
// generated from sources the indexer already reads, and bundled vendor code in
// it would otherwise look like app code.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true,
	".next": true, ".nuxt": true, ".svelte-kit": true, ".turbo": true, ".cache": true,
	".vercel": true, ".output": true,
	"coverage": true, "bower_components": true, "jspm_packages": true,
}

// Site is one location in app code.
type Site struct {
	File   string // relative to the project root, slash-separated
	Line   int
	Column int
}

// MemberSite is one `.name(...)` call. ReceiverPackage is set when the
// receiver chain starts at a package binding (`NextResponse.redirect` from
// "next/server" gives "next").
type MemberSite struct {
	Site
	ReceiverPackage string
	ReceiverGlobal  string
}

// PackageRef is one reference to a package (or a global it defines).
type PackageRef struct {
	Site
	Subpath string   // "" for the package root, "template" for "lodash/template"
	Global  string   // set when the reference is a free global like `$`
	Path    []string // member path from the binding, see jsparse.Ref
}

// Index is everything the reachability pass knows about a project's code.
type Index struct {
	Root        string
	FilesParsed int
	// Failed lists files that could not be parsed or were too large, with why.
	Failed map[string]string
	// imports[pkg] are import/require sites of the package (any subpath).
	imports map[string][]PackageRef
	// refs[pkg] are references to bindings of the package.
	refs map[string][]PackageRef
	// globals[name] are references to the free global `name`.
	globals map[string][]PackageRef
	// memberCalls[name] are `.name(...)` calls on any receiver.
	memberCalls map[string][]MemberSite
	// memberReads[name] are places that take `.name` as a value without
	// calling it, or destructure it from an untraced value.
	memberReads map[string][]MemberSite
	// computedLoads are calls that load a module by a computed name.
	computedLoads []Site
	// dataWords maps every word of the project's data files (JSON, YAML,
	// TOML) to a file it is in: a computed load can take its name from one.
	dataWords map[string]string
	// unparsed holds the text of files the indexer cannot parse, for a
	// conservative "is the package mentioned at all" check.
	unparsed map[string]string
	// configs holds workspace config files (see configFiles), searched like
	// unparsed files but not counted as application source.
	configs map[string]string
	// lines caches file contents split into lines for code snippets.
	lines map[string][]string
	// files are all source and unparsed-code files seen (relative paths).
	files []string
	// lockRoots are directories below Root that hold their own lockfile:
	// separate npm projects (e.g. an Angular "frontend/") whose imports
	// resolve to their own node_modules, not the root project's.
	lockRoots []string
	// fileOf maps each indexed file to its project (a lockRoot, or "").
	fileOf map[string]string
	// outside are links to source that lies outside Root, where it is not
	// indexed: what that code calls is unknown.
	outside []string
	// scripts are the npm scripts of every project package.json.
	scripts []ScriptSite
	// corpus holds every word of files outside source (see corpus.go);
	// corpusLarge lists files too large to tokenize at build time.
	corpus      map[string]bool
	corpusLarge []string

	scopeMu sync.Mutex
	scopes  map[string]*Index
}

var lockfileNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "bun.lock": true, "bun.lockb": true,
}

// Build walks root and indexes every JS/TS source file outside dependency and
// build-output directories. Errors reading individual files are recorded in
// Failed; only an unreadable root is returned as an error.
func Build(root string) (*Index, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	idx := &Index{
		Root:        abs,
		Failed:      map[string]string{},
		imports:     map[string][]PackageRef{},
		refs:        map[string][]PackageRef{},
		globals:     map[string][]PackageRef{},
		memberCalls: map[string][]MemberSite{},
		memberReads: map[string][]MemberSite{},
		unparsed:    map[string]string{},
		configs:     map[string]string{},
		lines:       map[string][]string{},
		fileOf:      map[string]string{},
		scopes:      map[string]*Index{},
		corpus:      map[string]bool{},
		dataWords:   map[string]string{},
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, err
	}

	var files []string
	err = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if rel, rerr := filepath.Rel(abs, path); rerr == nil {
				idx.Failed[filepath.ToSlash(rel)] = err.Error()
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != abs && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if rel, rerr := filepath.Rel(abs, path); rerr == nil && linksOutside(abs, path) {
				idx.outside = append(idx.outside, filepath.ToSlash(rel))
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // a pipe, socket or device holds no source
		}
		if lockfileNames[d.Name()] && filepath.Dir(path) != abs {
			if rel, rerr := filepath.Rel(abs, filepath.Dir(path)); rerr == nil {
				idx.lockRoots = append(idx.lockRoots, filepath.ToSlash(rel))
			}
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	// Longest first, so the nearest lockfile directory wins.
	sort.Slice(idx.lockRoots, func(i, j int) bool { return len(idx.lockRoots[i]) > len(idx.lockRoots[j]) })

	for _, path := range files {
		rel, _ := filepath.Rel(abs, path)
		rel = filepath.ToSlash(rel)
		idx.fileOf[rel] = idx.projectOf(rel)
		name := strings.ToLower(filepath.Base(path))
		ext := strings.ToLower(filepath.Ext(path))
		switch {
		case name == "package.json":
			if data, err := readCapped(path); err == nil {
				idx.indexScripts(rel, data)
			}
			idx.addCorpusFile(path, rel, name)
		case inOutputDir(rel) && (sourceExts[ext] || unparsedExts[ext]):
			if data, err := readCapped(path); err == nil {
				idx.configs[rel] = string(data)
			}
		case strings.HasSuffix(name, ".d.ts") || strings.HasSuffix(name, ".d.mts") || strings.HasSuffix(name, ".d.cts"):
			continue // type declarations hold no runtime calls
		case sourceExts[ext]:
			idx.files = append(idx.files, rel)
			idx.indexSource(path, rel, strings.HasSuffix(name, ".min.js"))
		case configFiles[name]:
			if data, err := readCapped(path); err == nil {
				idx.configs[rel] = string(data)
			}
		case unparsedExts[ext]:
			idx.files = append(idx.files, rel)
			if data, err := readCapped(path); err == nil {
				idx.unparsed[rel] = string(data)
			}
		default:
			idx.addCorpusFile(path, rel, filepath.Base(path))
		}
	}
	idx.addRepoExtras()
	return idx, nil
}

// linksOutside reports whether the link at path leads to a folder or source
// file outside root. Links within root need no handling: their target is
// indexed under its own name.
func linksOutside(root, path string) bool {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false // broken: nothing can be loaded through it
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	if rel, err := filepath.Rel(root, target); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	info, err := os.Stat(target)
	if err != nil {
		return false
	}
	ext := strings.ToLower(filepath.Ext(target))
	return info.IsDir() || info.Mode().IsRegular() && (sourceExts[ext] || unparsedExts[ext])
}

func readCapped(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxFileBytes {
		return nil, errTooLarge
	}
	return safefile.Read(path, MaxFileBytes)
}

type indexError string

func (e indexError) Error() string { return string(e) }

const errTooLarge = indexError("file larger than 2 MiB, not parsed")

func (idx *Index) indexSource(path, rel string, minified bool) {
	data, err := readCapped(path)
	if err != nil {
		idx.Failed[rel] = err.Error()
		if err == errTooLarge {
			if head, rerr := safefile.Read(path, maxRawBytes); rerr == nil {
				idx.unparsed[rel] = string(head)
			}
		}
		return
	}
	if minified {
		// Minified bundles are vendored third-party code; parsing them would
		// attribute library internals to the app. Keep them as text so any
		// package they mention stays potentially reachable.
		idx.unparsed[rel] = string(data)
		return
	}
	mod := parseSource(rel, data)
	if mod == nil {
		idx.Failed[rel] = "the parser ran out of stack or time on this file"
		idx.unparsed[rel] = string(data)
		return
	}
	if len(mod.Errors) > 0 {
		idx.Failed[rel] = mod.Errors[0]
		idx.unparsed[rel] = string(data)
		return
	}
	idx.FilesParsed++
	idx.lines[rel] = strings.Split(string(data), "\n")

	for _, imp := range mod.Imports {
		pkg, sub, ok := packageOf(imp.Specifier)
		if !ok {
			continue
		}
		idx.imports[pkg] = append(idx.imports[pkg], PackageRef{Site: Site{File: rel, Line: imp.Line, Column: 1}, Subpath: sub})
	}
	for _, r := range mod.Refs {
		site := Site{File: rel, Line: r.Line, Column: r.Column}
		if r.Global != "" {
			idx.globals[r.Global] = append(idx.globals[r.Global], PackageRef{Site: site, Global: r.Global, Path: r.Path})
			continue
		}
		pkg, sub, ok := packageOf(r.Specifier)
		if !ok {
			continue
		}
		idx.refs[pkg] = append(idx.refs[pkg], PackageRef{Site: site, Subpath: sub, Path: r.Path})
	}
	members := func(list []jsparse.MemberCall, dst map[string][]MemberSite) {
		for _, mc := range list {
			ms := MemberSite{Site: Site{File: rel, Line: mc.Line, Column: mc.Column}, ReceiverGlobal: mc.ReceiverGlobal}
			if pkg, _, ok := packageOf(mc.ReceiverSpecifier); ok {
				ms.ReceiverPackage = pkg
			}
			dst[mc.Name] = append(dst[mc.Name], ms)
		}
	}
	members(mod.MemberCalls, idx.memberCalls)
	members(mod.MemberReads, idx.memberReads)
	if mod.ComputedLoad > 0 {
		idx.computedLoads = append(idx.computedLoads, Site{File: rel, Line: mod.ComputedLoad, Column: 1})
	}
}

// packageOf splits an import specifier into npm package name and subpath.
// Relative, absolute, URL and node: built-in specifiers are not packages.
func packageOf(spec string) (pkg, sub string, ok bool) {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.Contains(spec, ":") || strings.HasPrefix(spec, "#") {
		return "", "", false
	}
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") {
		if len(parts) < 2 {
			return "", "", false
		}
		return parts[0] + "/" + parts[1], strings.Join(parts[2:], "/"), true
	}
	return parts[0], strings.Join(parts[1:], "/"), true
}

// Code returns the trimmed source line at site, or "".
func (idx *Index) Code(s Site) string {
	lines := idx.lines[s.File]
	if s.Line < 1 || s.Line > len(lines) {
		return ""
	}
	code := strings.TrimSpace(lines[s.Line-1])
	if len(code) > 160 {
		code = code[:157] + "..."
	}
	return code
}

// FailedFiles returns the sorted relative paths of files that were not parsed.
func (idx *Index) FailedFiles() []string {
	out := make([]string, 0, len(idx.Failed))
	for f := range idx.Failed {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// inOutputDir reports whether rel lies under a build-output directory.
func inOutputDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if outputDirs[p] {
			return true
		}
	}
	return false
}

// mentionedUntraced returns files that name pkg without a traced import of
// it — a conservative "maybe used":
//   - unparsed files, workspace configs and build-output files whose text
//     names pkg in a string or path (or, for globals, as an identifier);
//   - parsed source files that name pkg in a string literal but import it
//     in no way the parser records: `import type` (the app may load the
//     package another way, e.g. from a CDN at the same version),
//     require.resolve, or a loader that builds the specifier.
func (idx *Index) mentionedUntraced(pkg string, globals []string) []string {
	out := idx.mentionedUnparsed(pkg, globals)
	imported := map[string]bool{}
	for _, r := range idx.imports[pkg] {
		imported[r.File] = true
	}
	quoted := []string{`"` + pkg + `"`, `'` + pkg + `'`, "`" + pkg + "`", `"` + pkg + `/`, `'` + pkg + `/`, "`" + pkg + "/"}
	for _, f := range idx.files {
		if imported[f] {
			continue
		}
		if _, unparsed := idx.unparsed[f]; unparsed {
			continue
		}
	lines:
		for _, l := range idx.lines[f] {
			for _, q := range quoted {
				if strings.Contains(l, q) {
					out = append(out, f)
					break lines
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// mentionedUnparsed returns unparsed files whose text names pkg in a string
// literal (or, for globals, as an identifier) — a conservative "maybe used".
func (idx *Index) mentionedUnparsed(pkg string, globals []string) []string {
	var out []string
	texts := make(map[string]string, len(idx.unparsed)+len(idx.configs))
	for f, t := range idx.unparsed {
		texts[f] = t
	}
	for f, t := range idx.configs {
		texts[f] = t
	}
	for file, text := range texts {
		// A quoted specifier ("bootstrap") or a path segment
		// (node_modules/bootstrap/dist/js/bootstrap.js).
		if strings.Contains(text, `"`+pkg) || strings.Contains(text, `'`+pkg) || strings.Contains(text, "`"+pkg) || strings.Contains(text, "/"+pkg+"/") {
			out = append(out, file)
			continue
		}
		for _, g := range globals {
			if strings.Contains(text, g+"(") || strings.Contains(text, g+".") {
				out = append(out, file)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// HasSource reports whether any application source was found at all.
func (idx *Index) HasSource() bool {
	return idx.FilesParsed > 0 || len(idx.Failed) > 0 || len(idx.unparsed) > 0
}

func (idx *Index) allFiles() []string { return idx.files }

// projectOf returns the nearest lockfile directory containing rel, or "" for
// the scan root's project.
func (idx *Index) projectOf(rel string) string {
	for _, root := range idx.lockRoots {
		if strings.HasPrefix(rel, root+"/") {
			return root
		}
	}
	return ""
}

// ProjectFor maps a component's manifest (package.json path) to the project
// whose files can import it. Manifests outside the scan root, or in a
// workspace without its own lockfile, belong to the root project.
func (idx *Index) ProjectFor(manifest string) string {
	if manifest == "" || len(idx.lockRoots) == 0 {
		return ""
	}
	dir := filepath.Dir(manifest)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(idx.Root, dir)
	}
	rel, err := filepath.Rel(idx.Root, dir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return ""
	}
	return idx.projectOf(filepath.ToSlash(rel) + "/x")
}

// Scoped returns a view of the index restricted to one project's files.
// With no nested lockfiles it is the index itself.
func (idx *Index) Scoped(project string) *Index {
	if len(idx.lockRoots) == 0 {
		return idx
	}
	idx.scopeMu.Lock()
	defer idx.scopeMu.Unlock()
	if v, ok := idx.scopes[project]; ok {
		return v
	}
	in := func(file string) bool { return idx.fileOf[file] == project }
	v := &Index{
		Root:        idx.Root,
		Failed:      map[string]string{},
		imports:     map[string][]PackageRef{},
		refs:        map[string][]PackageRef{},
		globals:     map[string][]PackageRef{},
		memberCalls: map[string][]MemberSite{},
		memberReads: map[string][]MemberSite{},
		unparsed:    map[string]string{},
		configs:     map[string]string{},
		lines:       idx.lines,
		fileOf:      idx.fileOf,
		dataWords:   idx.dataWords,
	}
	filterRefs := func(src, dst map[string][]PackageRef) {
		for k, list := range src {
			for _, r := range list {
				if in(r.File) {
					dst[k] = append(dst[k], r)
				}
			}
		}
	}
	filterRefs(idx.imports, v.imports)
	filterRefs(idx.refs, v.refs)
	filterRefs(idx.globals, v.globals)
	filterMembers := func(src, dst map[string][]MemberSite) {
		for k, list := range src {
			for _, m := range list {
				if in(m.File) {
					dst[k] = append(dst[k], m)
				}
			}
		}
	}
	filterMembers(idx.memberCalls, v.memberCalls)
	filterMembers(idx.memberReads, v.memberReads)
	for _, s := range idx.computedLoads {
		if in(s.File) {
			v.computedLoads = append(v.computedLoads, s)
		}
	}
	for f, why := range idx.Failed {
		if in(f) {
			v.Failed[f] = why
		}
	}
	for _, sc := range idx.scripts {
		if in(sc.File) {
			v.scripts = append(v.scripts, sc)
		}
	}
	for f, text := range idx.unparsed {
		if in(f) {
			v.unparsed[f] = text
		}
	}
	for f, text := range idx.configs {
		if in(f) {
			v.configs[f] = text
		}
	}
	for _, f := range idx.outside {
		if idx.projectOf(f) == project {
			v.outside = append(v.outside, f)
		}
	}
	for _, f := range idx.files {
		if in(f) {
			v.files = append(v.files, f)
			if _, failed := idx.Failed[f]; !failed && idx.lines[f] != nil {
				v.FilesParsed++
			}
		}
	}
	idx.scopes[project] = v
	return v
}
