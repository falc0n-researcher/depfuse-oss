package reach

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/jsparse"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// AnalyzerVersion identifies the reachability logic in scan metadata. Bump it
// whenever matching rules change, so published numbers can be reproduced.
const AnalyzerVersion = "depfuse-reach/3"

// maxCallPaths caps how many call sites a finding lists.
const maxCallPaths = 5

// Analyzer assesses findings against one project's index.
type Analyzer struct {
	Index   *Index
	Symbols *Symbols
	// ParserVersion is recorded in metadata (vendored esbuild version).
	ParserVersion string

	rawMu sync.Mutex
	raw   map[string]string // text of unparsed files, see rawText

	wordsOnce sync.Once
	words     map[string]bool // see usageWords
	wordsErr  error
}

// Meta returns reproducibility metadata for the scan.
func (a *Analyzer) Meta() *models.ReachabilityMeta {
	m := &models.ReachabilityMeta{
		Analyzer:       AnalyzerVersion,
		SymbolsVersion: a.Symbols.Version,
		SymbolsHash:    a.Symbols.Hash(),
		FilesParsed:    a.Index.FilesParsed,
		FilesFailed:    len(a.Index.Failed),
		FailedFiles:    a.Index.FailedFiles(),
	}
	if a.ParserVersion != "" {
		m.Analyzer += " (" + a.ParserVersion + ")"
	}
	if !a.Index.HasSource() {
		m.Message = "No JavaScript/TypeScript application source found; every finding is treated as reachable."
	} else if m.FilesFailed > 0 {
		m.Message = fmt.Sprintf("%d file(s) could not be parsed; packages they mention are treated as reachable.", m.FilesFailed)
	}
	return m
}

type hit struct {
	ref    PackageRef
	symbol string
	// receiverKnown is true when the hit is traced to this package's binding
	// (as opposed to a method call on an untraced receiver).
	receiverKnown bool
	file          bool   // presence of a file, not a code reference
	script        string // npm script that runs the package's command
	method        bool   // matched by method name only
}

// Assess returns the reachability evidence for one finding.
//
// A package installed under an alias is assessed by each name code can import
// it by, and the most exposed answer stands.
func (a *Analyzer) Assess(comp models.Component, cve models.CveMatch) *models.Reachability {
	rank := map[models.ReachabilityStatus]int{models.ReachReachable: 2, models.ReachPotentiallyReachable: 1}
	var worst *models.Reachability
	for _, name := range comp.InstalledAs() {
		r := a.assessAs(comp, cve, name)
		if worst == nil || rank[r.Status] > rank[worst.Status] {
			worst = r
		}
	}
	return worst
}

// assessAs assesses comp as imported by the name pkg.
func (a *Analyzer) assessAs(comp models.Component, cve models.CveMatch, pkg string) *models.Reachability {
	// Only files of the project that installed this component can import it.
	idx := a.Index.Scoped(a.Index.ProjectFor(comp.Manifest))
	if !idx.HasSource() {
		return &models.Reachability{
			Status: models.ReachPotentiallyReachable,
			Tier:   models.TierUnknown,
			Reason: "No application source found to analyze — treated as reachable.",
		}
	}

	ids := append([]string{cve.OSVID, cve.GHSAID, cve.CVEID}, cve.Aliases...)
	entry := a.Symbols.Lookup(comp.Name, ids...).as(pkg)
	imports := idx.imports[pkg]

	if !models.AppResolvable(comp.InstallPath) {
		return a.assessNested(comp, entry)
	}

	if entry == nil {
		r := &models.Reachability{
			Status: models.ReachPotentiallyReachable,
			Tier:   models.TierLoaded,
		}
		if len(imports) > 0 {
			r.Reason = fmt.Sprintf("%s is imported at %s; no curated vulnerable-symbol data for this advisory — treated as reachable.", pkg, siteString(imports[0].Site))
			for _, imp := range firstN(imports, maxCallPaths) {
				r.CallPaths = append(r.CallPaths, models.CallPath{Steps: []models.CallStep{
					a.step(imp.Site, "import "+importName(pkg, imp.Subpath)),
				}})
			}
		} else {
			r.Reason = fmt.Sprintf("No curated vulnerable-symbol data for this advisory; %s is not imported by app code directly%s — treated as reachable.", pkg, viaChain(comp))
		}
		r.Unknowns = []string{"no curated vulnerable-symbol data"}
		return r
	}

	r := &models.Reachability{
		Tier:         models.TierFunction,
		Symbols:      entry.SymbolNames(),
		SymbolSource: entry.ID,
	}
	hits, unknowns := a.match(idx, entry)

	if len(hits) > 0 {
		r.Status = models.ReachReachable
		first := hits[0]
		switch {
		case first.script != "":
			r.Reason = fmt.Sprintf("The npm script %q in %s runs %s, which reaches this advisory's vulnerable code.", first.script, first.ref.File, first.symbol)
		case first.file:
			r.Reason = fmt.Sprintf("%s is present, which exposes this advisory's vulnerable code path.", first.ref.File)
		case first.receiverKnown:
			r.Reason = fmt.Sprintf("App code reaches %s at %s.", first.symbol, siteString(first.ref.Site))
		default:
			r.Reason = fmt.Sprintf("App code calls %s at %s; the receiver is not traced, so it is assumed to come from %s.", first.symbol, siteString(first.ref.Site), pkg)
		}
		for _, h := range firstN(hits, maxCallPaths) {
			r.CallPaths = append(r.CallPaths, a.callPath(pkg, comp.Version, h))
		}
		if len(hits) > maxCallPaths {
			r.Reason += fmt.Sprintf(" %d more site(s) not listed.", len(hits)-maxCallPaths)
		}
		return r
	}

	// Nothing in app code references the symbols. Anything we cannot see keeps
	// the finding potentially reachable.
	if files := idx.mentionedUntraced(pkg, entry.Globals); len(files) > 0 {
		unknowns = append(unknowns, fmt.Sprintf("%s is named in file(s) without a traced import (type-only import, string loader, build output or unparsed file): %s", pkg, strings.Join(firstNStr(files, 3), ", ")))
	}
	if len(idx.outside) > 0 {
		unknowns = append(unknowns, fmt.Sprintf("%s links to code outside the scanned folder, which is not analyzed", idx.outside[0]))
	}
	if file := idx.dataWords[pkg]; file != "" && len(idx.computedLoads) > 0 {
		unknowns = append(unknowns, fmt.Sprintf("%s loads a module by a computed name, and %s names %s", siteString(idx.computedLoads[0]), file, pkg))
	}
	if !entry.hasBin() {
		if sc := idx.scriptsRunning(pkg); len(sc) > 0 {
			unknowns = append(unknowns, fmt.Sprintf("the npm script %q in %s runs a command named %s, and command-line code paths are not analyzed", sc[0].Name, sc[0].File, pkg))
		}
	}
	switch {
	case !comp.DependentsKnown:
		unknowns = append(unknowns, fmt.Sprintf("lockfile does not record which packages depend on %s; calls from dependency code cannot be ruled out", pkg))
	case len(entry.unsafeDependents(comp.Dependents)) > 0:
		deps := entry.unsafeDependents(comp.Dependents)
		unknowns = append(unknowns, fmt.Sprintf("also a dependency of %s; calls made inside dependency code are not analyzed", listShort(deps, 3)))
	}

	if len(unknowns) > 0 {
		r.Status = models.ReachPotentiallyReachable
		r.Reason = fmt.Sprintf("App code does not reference %s, but %s — treated as reachable.", strings.Join(r.Symbols, ", "), unknowns[0])
		r.Unknowns = unknowns
		return r
	}

	r.Status = models.ReachNotReached
	if len(imports) == 0 && !usesGlobals(idx, entry) {
		r.Reason = fmt.Sprintf("%s is never imported by app code and no other installed package depends on it (%d files analyzed).", pkg, idx.FilesParsed)
	} else {
		r.Reason = fmt.Sprintf("%s is in use, but app code never references %s (%d files analyzed).", pkg, strings.Join(r.Symbols, ", "), idx.FilesParsed)
	}
	return r
}

// assessNested handles a copy installed inside another package
// (node_modules/a/node_modules/pkg). App imports of pkg resolve to a
// different copy, so only the packages that load this copy can reach it.
func (a *Analyzer) assessNested(comp models.Component, entry *Entry) *models.Reachability {
	r := &models.Reachability{Tier: models.TierLoaded}
	if entry != nil {
		r.Tier = models.TierFunction
		r.Symbols = entry.SymbolNames()
		r.SymbolSource = entry.ID
	}
	where := fmt.Sprintf("%s@%s is a nested copy at %s; app imports of %s resolve to a different copy", comp.Name, comp.Version, comp.InstallPath, comp.Name)
	deps := entry.unsafeDependents(comp.Dependents)
	switch {
	case comp.DependentsKnown && len(deps) == 0 && entry != nil:
		r.Status = models.ReachNotReached
		if len(comp.Dependents) > 0 {
			r.Reason = fmt.Sprintf("%s, and it is loaded only by %s, which the advisory states is not affected.", where, listShort(comp.Dependents, 3))
		} else {
			r.Reason = where + ", and no installed package loads this copy."
		}
	case comp.DependentsKnown && len(deps) > 0:
		r.Status = models.ReachPotentiallyReachable
		r.Reason = fmt.Sprintf("%s. It is loaded only by %s, whose code is not analyzed — treated as reachable.", where, listShort(deps, 3))
		r.Unknowns = []string{"calls made inside " + listShort(deps, 3) + " are not analyzed"}
	default:
		r.Status = models.ReachPotentiallyReachable
		r.Reason = where + "; which packages load it is unknown — treated as reachable."
		r.Unknowns = []string{"loaders of this copy unknown"}
	}
	if entry == nil {
		r.Unknowns = append(r.Unknowns, "no curated vulnerable-symbol data")
	}
	return r
}

// match finds trigger hits for entry, plus reasons the match is incomplete.
func (a *Analyzer) match(idx *Index, e *Entry) ([]hit, []string) {
	pkg := e.Package
	var hits []hit
	var unknowns []string

	// Root-module references (imports of the package itself and its globals).
	var rootRefs []PackageRef
	for _, r := range idx.refs[pkg] {
		if r.Subpath == "" {
			rootRefs = append(rootRefs, r)
		}
	}
	for _, g := range e.Globals {
		rootRefs = append(rootRefs, idx.globals[g]...)
	}
	inUse := len(idx.imports[pkg]) > 0 || len(rootRefs) > 0

	escapes := 0
	var escapeSite, readSite *Site
	readName := ""
	for _, t := range e.Triggers {
		sym := t.Describe(pkg)
		switch {
		case t.Export != "":
			for _, r := range rootRefs {
				p := normalize(r.Path)
				switch {
				case t.Export == "." && len(p) > 0 && p[0] == jsparse.Call:
					hits = append(hits, hit{ref: r, symbol: sym, receiverKnown: true})
				case len(p) > 0 && p[0] == t.Export:
					hits = append(hits, hit{ref: r, symbol: sym, receiverKnown: true})
				case len(p) == 0 || p[0] == jsparse.Dynamic:
					escapes++
					if escapeSite == nil {
						s := r.Site
						escapeSite = &s
					}
				}
			}
		case t.Module != "":
			sub := strings.TrimPrefix(t.Module, pkg+"/")
			for _, imp := range idx.imports[pkg] {
				if imp.Subpath == sub || strings.TrimSuffix(imp.Subpath, ".js") == sub {
					hits = append(hits, hit{ref: imp, symbol: sym, receiverKnown: true})
				}
			}
		case t.Method != "":
			if !inUse {
				continue
			}
			for _, s := range idx.memberCalls[t.Method] {
				// A receiver that is plainly another package's export (e.g.
				// Next's NextResponse.redirect for an express advisory) is not
				// this package's object. Unknown receivers still count.
				if s.ReceiverPackage != "" && s.ReceiverPackage != pkg {
					continue
				}
				hits = append(hits, hit{ref: PackageRef{Site: s.Site, Global: s.ReceiverGlobal}, symbol: sym, method: true, receiverKnown: s.ReceiverPackage == pkg || contains(e.Globals, s.ReceiverGlobal)})
			}
			// The method taken as a value may be called later. `.name` on a
			// global (window.location) is that global's own property.
			for _, s := range idx.memberReads[t.Method] {
				if readSite != nil || s.ReceiverPackage != "" && s.ReceiverPackage != pkg ||
					s.ReceiverGlobal != "" && !contains(e.Globals, s.ReceiverGlobal) {
					continue
				}
				site := s.Site
				readSite, readName = &site, t.Method
			}
		case t.File != "":
			for _, f := range idx.allFiles() {
				if matchFileAnyDepth(t.File, f) {
					hits = append(hits, hit{ref: PackageRef{Site: Site{File: f}}, symbol: sym, file: true})
				}
			}
		case t.Bin != "":
			for _, sc := range idx.scriptsRunning(t.Bin) {
				hits = append(hits, hit{ref: PackageRef{Site: sc.Site}, symbol: sym, receiverKnown: true, script: sc.Name})
			}
		case t.Always:
			for _, sc := range idx.scriptsRunning(pkg) {
				hits = append(hits, hit{ref: PackageRef{Site: sc.Site}, symbol: sym, receiverKnown: true, script: sc.Name})
			}
			for _, imp := range idx.imports[pkg] {
				hits = append(hits, hit{ref: imp, symbol: sym, receiverKnown: true})
			}
			for _, g := range e.Globals {
				for _, r := range idx.globals[g] {
					hits = append(hits, hit{ref: r, symbol: sym, receiverKnown: true})
				}
			}
		}
	}
	if escapes > 0 && len(hits) == 0 {
		unknowns = append(unknowns, fmt.Sprintf("the %s binding is passed around or accessed dynamically at %s (%d site(s)), so its uses cannot be traced", pkg, siteString(*escapeSite), escapes))
	}
	if readSite != nil && len(hits) == 0 {
		unknowns = append(unknowns, fmt.Sprintf("a member named %s is taken as a value at %s, and may be this package's method", readName, siteString(*readSite)))
	}
	// Traced hits first, then by location, so the headline call path is the
	// most convincing one.
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].receiverKnown != hits[j].receiverKnown {
			return hits[i].receiverKnown
		}
		if ti, tj := isTestFile(hits[i].ref.File), isTestFile(hits[j].ref.File); ti != tj {
			return tj // production code before tests
		}
		if hits[i].ref.File != hits[j].ref.File {
			return hits[i].ref.File < hits[j].ref.File
		}
		if hits[i].ref.Line != hits[j].ref.Line {
			return hits[i].ref.Line < hits[j].ref.Line
		}
		return !hits[i].method && hits[j].method // name the export, not the bare method
	})
	return dedupe(hits), unknowns
}

// normalize drops a leading "default" so ES default imports of CommonJS
// packages (`import _ from "lodash"; _.template`) match like `require`.
func normalize(p []string) []string {
	if len(p) > 0 && p[0] == "default" {
		return p[1:]
	}
	return p
}

func (a *Analyzer) callPath(pkg, version string, h hit) models.CallPath {
	var steps []models.CallStep
	if h.ref.File != "" {
		// Show the import that brought the package into this file, when it is
		// on a different line from the use.
		for _, imp := range a.Index.imports[pkg] {
			if imp.File == h.ref.File && imp.Line != h.ref.Line && imp.Line < h.ref.Line {
				steps = append(steps, a.step(imp.Site, "import "+importName(pkg, imp.Subpath)))
				break
			}
		}
		label := h.symbol
		if h.ref.Global != "" {
			label = h.ref.Global + " (global " + pkg + ")"
		}
		steps = append(steps, a.step(h.ref.Site, label))
	}
	steps = append(steps, models.CallStep{Symbol: fmt.Sprintf("%s@%s %s (vulnerable)", pkg, version, h.symbol)})
	return models.CallPath{Steps: steps}
}

func (a *Analyzer) step(s Site, symbol string) models.CallStep {
	st := models.CallStep{File: s.File, Symbol: symbol, Code: a.Index.Code(s)}
	if s.Line > 0 {
		st.Line = s.Line
		st.Column = s.Column
	}
	return st
}

func dedupe(hits []hit) []hit {
	seen := map[string]bool{}
	out := hits[:0]
	for _, h := range hits {
		k := fmt.Sprintf("%s:%d", h.ref.File, h.ref.Line) // one hit per site; the first (most specific) trigger wins
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, h)
	}
	return out
}

// isTestFile reports whether a path looks like test code. Test files still
// count as app code (conservative); they are only ranked after production
// call sites so the headline call path is a production one.
func isTestFile(file string) bool {
	f := "/" + strings.ToLower(file)
	for _, dir := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/e2e/", "/cypress/"} {
		if strings.Contains(f, dir) {
			return true
		}
	}
	base := path.Base(f)
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.Contains(base, ".cy.")
}

func usesGlobals(idx *Index, e *Entry) bool {
	for _, g := range e.Globals {
		if len(idx.globals[g]) > 0 {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	if v == "" {
		return false
	}
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func siteString(s Site) string {
	if s.Line > 0 {
		return fmt.Sprintf("%s:%d", s.File, s.Line)
	}
	return s.File
}

func importName(pkg, sub string) string {
	if sub == "" {
		return pkg
	}
	return pkg + "/" + sub
}

func viaChain(c models.Component) string {
	if len(c.Path) > 1 {
		return " (pulled in via " + strings.Join(c.Path[:len(c.Path)-1], " > ") + ")"
	}
	return ""
}

func listShort(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
}

func firstN[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstNStr(s []string, n int) []string { return firstN(s, n) }

// matchFileAnyDepth reports whether pattern matches file, or any trailing
// part of file that starts at a directory boundary. A Next.js app kept in a
// subfolder (renderer/middleware.ts, apps/web/src/middleware.ts) must count
// as having middleware: matching only from the scan root would suppress a
// finding the app is exposed to.
func matchFileAnyDepth(pattern, file string) bool {
	for rest := file; ; {
		if ok, _ := path.Match(pattern, rest); ok {
			return true
		}
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return false
		}
		rest = rest[i+1:]
	}
}
