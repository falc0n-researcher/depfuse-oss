// Package jsparse is depfuse's narrow window onto esbuild's JS/TS parser.
//
// esbuild keeps its parser in internal packages; this wrapper lives inside the
// vendored tree so it may import them, and exposes only what reachability
// analysis needs: a file's import records and every reference to an imported
// binding or free global, flattened into a member path with its source line.
//
// The analysis is static and syntactic. Nothing is executed and no types are
// resolved. Callers must treat anything this package cannot see (dynamic
// member access, a binding that escapes, a parse failure) as unknown, never as
// "not referenced".
package jsparse

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/ast"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/config"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/helpers"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/js_ast"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/js_parser"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/internal/logger"
)

// Call marks a call in a Ref path: `_.template(x)` is ["default"?, "template", Call].
const Call = "()"

// Dynamic marks a computed member access whose key is not a string literal.
const Dynamic = "[?]"

// ImportKind says how a module was loaded.
type ImportKind string

const (
	ImportESM     ImportKind = "import"
	ImportRequire ImportKind = "require"
	ImportDynamic ImportKind = "dynamic-import"
	ImportResolve ImportKind = "require.resolve"
	ImportOther   ImportKind = "other"
)

// Import is one import/require of a module specifier.
type Import struct {
	Specifier string     `json:"specifier"`
	Kind      ImportKind `json:"kind"`
	Line      int        `json:"line"`
}

// Ref is one use of an imported binding or free global.
//
// Specifier is the module the binding came from ("" for a global). Path is the
// member chain from the binding: an ES named import starts with its export
// name, a default import with "default", a namespace import or require()
// result with nothing. Calls appear as Call and computed keys as Dynamic.
type Ref struct {
	Specifier string   `json:"specifier,omitempty"`
	Global    string   `json:"global,omitempty"`
	Path      []string `json:"path"`
	Line      int      `json:"line"`
	Column    int      `json:"column"`
}

// MemberCall is one `.name(...)` call. When the receiver chain is rooted at an
// imported binding or a free global, ReceiverSpecifier/ReceiverGlobal say
// which; both are empty for locals and parameters (e.g. `res`).
type MemberCall struct {
	Name              string `json:"name"`
	Line              int    `json:"line"`
	Column            int    `json:"column"`
	ReceiverSpecifier string `json:"receiverSpecifier,omitempty"`
	ReceiverGlobal    string `json:"receiverGlobal,omitempty"`
}

// Module is the parse result for one file.
type Module struct {
	Imports []Import `json:"imports"`
	Refs    []Ref    `json:"refs"`
	// MemberCalls lists every `.name(...)` call in the file, whatever the
	// receiver. Used for methods reached through objects the parser cannot
	// trace (e.g. express `res.redirect`).
	MemberCalls []MemberCall `json:"memberCalls,omitempty"`
	// MemberReads lists members taken as values rather than called:
	// `res.redirect.bind(res)`, `run(zip.extractAllTo)`, and destructured
	// names (`const { extractAllTo } = zip`) of a value that is not an import.
	MemberReads []MemberCall `json:"memberReads,omitempty"`
	// ComputedLoad is the line of the first require() or import() whose
	// argument is not a string literal, or 0.
	ComputedLoad int `json:"computedLoad,omitempty"`
	// Errors holds parse errors. A file with errors must be treated as unknown.
	Errors []string `json:"errors,omitempty"`
}

// Parse parses JS, JSX, TS or TSX source. The loader is picked from the file
// extension; plain .js/.cjs/.mjs is tried with JSX first (common in React apps)
// and retried without it on failure.
func Parse(path, contents string) *Module {
	ext := strings.ToLower(filepath.Ext(path))
	var attempts []config.Options
	switch ext {
	case ".ts", ".mts", ".cts":
		attempts = []config.Options{{TS: config.TSOptions{Parse: true}}}
	case ".tsx":
		attempts = []config.Options{{TS: config.TSOptions{Parse: true}, JSX: config.JSXOptions{Parse: true}}}
	case ".jsx":
		attempts = []config.Options{{JSX: config.JSXOptions{Parse: true}}}
	default:
		attempts = []config.Options{{JSX: config.JSXOptions{Parse: true}}, {}}
	}

	var last *Module
	for _, opts := range attempts {
		opts.Mode = config.ModeBundle // bundle mode records require() calls and named imports
		opts.Platform = config.PlatformNode
		m := parseWith(path, contents, opts)
		if len(m.Errors) == 0 {
			return m
		}
		last = m
	}
	return last
}

func parseWith(path, contents string, opts config.Options) *Module {
	log := logger.NewDeferLog(logger.DeferLogNoVerboseOrDebug, nil)
	source := logger.Source{
		Index:    0,
		KeyPath:  logger.Path{Text: path, Namespace: "file"},
		Contents: contents,
	}
	tree, ok := js_parser.Parse(log, source, js_parser.OptionsFromConfig(&opts))

	m := &Module{}
	for _, msg := range log.Done() {
		if msg.Kind == logger.Error {
			m.Errors = append(m.Errors, msg.Data.Text)
		}
	}
	if !ok {
		if len(m.Errors) == 0 {
			m.Errors = append(m.Errors, "parse failed")
		}
		return m
	}

	w := newWalker(&tree, contents)
	w.collectBindings()
	w.walkAll()

	m.Imports = w.imports()
	m.Refs = w.refs
	m.MemberCalls = w.memberCalls
	m.MemberReads = w.memberReads
	m.ComputedLoad = w.computedLoad
	return m
}

// binding is a local variable bound to (a member path of) a module.
type binding struct {
	record uint32
	path   []string
}

type walker struct {
	tree        *js_ast.AST
	lineStarts  []int
	requires    map[ast.Ref]binding // const x = require("m")[.a.b]
	namespaces  map[ast.Ref]uint32  // import * as ns from "m"
	refs        []Ref
	memberCalls []MemberCall
	memberReads []MemberCall
	// computedLoad is the first line that loads a module by a computed name.
	computedLoad int
	recordLines  map[uint32]int
	// traced holds destructuring patterns whose source is an import; their
	// names are already covered by requires.
	traced map[js_ast.B]bool
	// written holds the name offsets of assigned members (`x.name = v`).
	written map[int32]bool
	// consumed holds the start offsets of initializers whose value became a
	// tracked binding (`const _ = require("lodash")`); they are not uses.
	consumed map[int32]bool
}

func newWalker(tree *js_ast.AST, contents string) *walker {
	starts := []int{0}
	for i := 0; i < len(contents); i++ {
		if contents[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &walker{
		tree:        tree,
		lineStarts:  starts,
		requires:    map[ast.Ref]binding{},
		namespaces:  map[ast.Ref]uint32{},
		recordLines: map[uint32]int{},
		consumed:    map[int32]bool{},
		traced:      map[js_ast.B]bool{},
		written:     map[int32]bool{},
	}
}

func (w *walker) pos(loc logger.Loc) (line, col int) {
	off := int(loc.Start)
	i := sort.Search(len(w.lineStarts), func(i int) bool { return w.lineStarts[i] > off }) - 1
	if i < 0 {
		i = 0
	}
	return i + 1, off - w.lineStarts[i] + 1
}

func (w *walker) follow(ref ast.Ref) ast.Ref {
	for i := 0; i < 64; i++ {
		if int(ref.InnerIndex) >= len(w.tree.Symbols) {
			return ref
		}
		link := w.tree.Symbols[ref.InnerIndex].Link
		if link == ast.InvalidRef {
			return ref
		}
		ref = link
	}
	return ref
}

func (w *walker) symbol(ref ast.Ref) *ast.Symbol {
	ref = w.follow(ref)
	if int(ref.InnerIndex) >= len(w.tree.Symbols) {
		return nil
	}
	return &w.tree.Symbols[ref.InnerIndex]
}

func (w *walker) imports() []Import {
	out := make([]Import, 0, len(w.tree.ImportRecords))
	for i, rec := range w.tree.ImportRecords {
		kind := ImportOther
		switch rec.Kind {
		case ast.ImportStmt:
			kind = ImportESM
		case ast.ImportRequire:
			kind = ImportRequire
		case ast.ImportDynamic:
			kind = ImportDynamic
		case ast.ImportRequireResolve:
			kind = ImportResolve
		}
		line, _ := w.pos(rec.Range.Loc)
		if l, ok := w.recordLines[uint32(i)]; ok && line == 0 {
			line = l
		}
		out = append(out, Import{Specifier: rec.Path.Text, Kind: kind, Line: line})
	}
	return out
}

// ---- pass 1: bindings ---------------------------------------------------

var (
	exprType    = reflect.TypeOf(js_ast.Expr{})
	stmtType    = reflect.TypeOf(js_ast.Stmt{})
	bindingType = reflect.TypeOf(js_ast.Binding{})
	scopeType   = reflect.TypeOf(&js_ast.Scope{})
)

func (w *walker) eachStmt(fn func(js_ast.Stmt)) {
	for _, part := range w.tree.Parts {
		for _, s := range part.Stmts {
			visitStmts(reflect.ValueOf(s), fn)
		}
	}
}

// visitStmts calls fn for every statement reachable from v.
func visitStmts(v reflect.Value, fn func(js_ast.Stmt)) {
	walkValue(v, func(v reflect.Value) bool {
		if v.Type() == stmtType {
			fn(v.Interface().(js_ast.Stmt))
		}
		return true
	})
}

func (w *walker) collectBindings() {
	w.eachStmt(func(s js_ast.Stmt) {
		switch d := s.Data.(type) {
		case *js_ast.SImport:
			if d.StarNameLoc != nil {
				w.namespaces[w.follow(d.NamespaceRef)] = d.ImportRecordIndex
			}
		case *js_ast.SLocal:
			for _, decl := range d.Decls {
				if decl.ValueOrNil.Data == nil {
					continue
				}
				root, path := flatten(decl.ValueOrNil)
				var rec uint32
				var base []string
				switch r := root.Data.(type) {
				case *js_ast.ERequireString:
					rec = r.ImportRecordIndex
				case *js_ast.EIdentifier:
					b, ok := w.requires[w.follow(r.Ref)]
					if !ok {
						continue
					}
					rec, base = b.record, b.path
				default:
					continue
				}
				full := append(append([]string{}, base...), path...)
				if !hasCall(path) {
					w.traced[decl.Binding.Data] = true
				}
				// A pure alias (`const _ = require("x")`, `const { a } = _`) is
				// not a use; an initializer that calls something
				// (`const render = _.template(s)`) is, and stays visible.
				if w.bind(decl.Binding, rec, full) && !hasCall(path) {
					w.consumed[decl.ValueOrNil.Loc.Start] = true
				}
			}
		}
	})
}

// bind records the binding and reports whether the whole value was captured
// (a rest/spread or computed key leaves part of it untracked, so the
// initializer then still counts as a use).
func (w *walker) bind(b js_ast.Binding, rec uint32, path []string) bool {
	switch d := b.Data.(type) {
	case *js_ast.BIdentifier:
		w.requires[w.follow(d.Ref)] = binding{record: rec, path: path}
		return true
	case *js_ast.BObject:
		all := true
		for _, p := range d.Properties {
			if p.IsSpread || p.IsComputed {
				all = false
				continue
			}
			key, ok := p.Key.Data.(*js_ast.EString)
			if !ok {
				all = false
				continue
			}
			sub := append(append([]string{}, path...), helpers.UTF16ToString(key.Value))
			if !w.bind(p.Value, rec, sub) {
				all = false
			}
		}
		return all
	}
	return false
}

func hasCall(path []string) bool {
	for _, p := range path {
		if p == Call {
			return true
		}
	}
	return false
}

// flatten splits a member/call chain into its root expression and path.
func flatten(e js_ast.Expr) (js_ast.Expr, []string) {
	var path []string
	for {
		switch d := e.Data.(type) {
		case *js_ast.EDot:
			path = append(path, d.Name)
			e = d.Target
			continue
		case *js_ast.EIndex:
			if s, ok := d.Index.Data.(*js_ast.EString); ok {
				path = append(path, helpers.UTF16ToString(s.Value))
			} else {
				path = append(path, Dynamic)
			}
			e = d.Target
			continue
		case *js_ast.ECall:
			path = append(path, Call)
			e = d.Target
			continue
		}
		break
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return e, path
}

// ---- pass 2: references -------------------------------------------------

func (w *walker) walkAll() {
	for _, part := range w.tree.Parts {
		for _, s := range part.Stmts {
			w.walk(reflect.ValueOf(s))
		}
	}
}

// walk visits v, emitting a Ref for each maximal member/call chain rooted at
// an imported binding, require(), or free global.
func (w *walker) walk(v reflect.Value) {
	walkValue(v, func(v reflect.Value) bool {
		switch v.Type() {
		case stmtType:
			w.reexports(v.Interface().(js_ast.Stmt))
			return true
		case bindingType:
			w.destructured(v.Interface().(js_ast.Binding))
			return true
		case exprType:
		default:
			return true
		}
		e := v.Interface().(js_ast.Expr)
		emit := !w.consumed[e.Loc.Start]
		switch d := e.Data.(type) {
		case *js_ast.EImportCall:
			w.loadsComputed(e.Loc)
		case *js_ast.EBinary:
			if d.Op == js_ast.BinOpAssign {
				w.assigned(d.Left)
			}
		case *js_ast.EDot, *js_ast.EIndex, *js_ast.ECall:
			w.chain(e, emit)
			return false
		case *js_ast.EIdentifier, *js_ast.EImportIdentifier, *js_ast.ERequireString:
			if emit {
				w.emit(e, nil, e.Loc)
			}
			return false
		}
		return true
	})
}

// reexports records names passed on to other modules. Whoever imports them
// from this file uses the package, so a re-export counts as a use.
func (w *walker) reexports(s js_ast.Stmt) {
	add := func(rec uint32, path []string, at logger.Loc) {
		r := Ref{Specifier: w.spec(rec), Path: path}
		r.Line, r.Column = w.pos(at)
		w.refs = append(w.refs, r)
	}
	switch d := s.Data.(type) {
	case *js_ast.SExportStar: // export * from "m"
		add(d.ImportRecordIndex, []string{}, s.Loc)
	case *js_ast.SExportFrom: // export { a as b } from "m"
		for _, it := range d.Items {
			name := it.OriginalName
			if ni, ok := w.tree.NamedImports[w.follow(it.Name.Ref)]; ok {
				name = ni.Alias
			}
			add(d.ImportRecordIndex, []string{name}, it.Name.Loc)
		}
	case *js_ast.SExportClause: // import { a } from "m"; export { a }
		for _, it := range d.Items {
			ref := w.follow(it.Name.Ref)
			if ni, ok := w.tree.NamedImports[ref]; ok {
				path := []string{}
				if !ni.AliasIsStar {
					path = append(path, ni.Alias)
				}
				add(ni.ImportRecordIndex, path, it.Name.Loc)
			} else if rec, ok := w.namespaces[ref]; ok {
				add(rec, []string{}, it.Name.Loc)
			} else if b, ok := w.requires[ref]; ok {
				add(b.record, append([]string{}, b.path...), it.Name.Loc)
			}
		}
	}
}

// destructured records the names a pattern takes from an untraced value.
func (w *walker) destructured(b js_ast.Binding) {
	d, ok := b.Data.(*js_ast.BObject)
	if !ok || w.traced[b.Data] {
		return
	}
	for _, p := range d.Properties {
		if key, ok := p.Key.Data.(*js_ast.EString); ok && !p.IsComputed && !p.IsSpread {
			w.read(helpers.UTF16ToString(key.Value), p.Key.Loc, js_ast.Expr{})
		}
	}
}

// assigned handles the left side of an assignment: `x.name = v` does not read
// name, and `({ name } = x)` does.
func (w *walker) assigned(left js_ast.Expr) {
	switch d := left.Data.(type) {
	case *js_ast.EDot:
		w.written[d.NameLoc.Start] = true
	case *js_ast.EObject:
		for _, p := range d.Properties {
			if key, ok := p.Key.Data.(*js_ast.EString); ok {
				w.read(helpers.UTF16ToString(key.Value), p.Key.Loc, js_ast.Expr{})
			}
		}
	}
}

// member builds a MemberCall. root is what the receiver chain starts at, or
// an empty expression when there is no receiver.
func (w *walker) member(name string, at logger.Loc, root js_ast.Expr) MemberCall {
	mc := MemberCall{Name: name}
	mc.Line, mc.Column = w.pos(at)
	if root.Data != nil {
		mc.ReceiverSpecifier, mc.ReceiverGlobal = w.rootOf(root)
	}
	return mc
}

func (w *walker) read(name string, at logger.Loc, root js_ast.Expr) {
	if !w.written[at.Start] {
		w.memberReads = append(w.memberReads, w.member(name, at, root))
	}
}

func (w *walker) loadsComputed(at logger.Loc) {
	if line, _ := w.pos(at); w.computedLoad == 0 || line < w.computedLoad {
		w.computedLoad = line
	}
}

func (w *walker) chain(e js_ast.Expr, emit bool) {
	root, path := flatten(e)
	if emit {
		w.emit(root, path, e.Loc)
	}

	// Record `.name(` member calls on any receiver, and walk the parts of the
	// chain that are not themselves the chain (call args, computed keys, root).
	cur, called := e, false // called: cur is the target of a call
	for {
		switch d := cur.Data.(type) {
		case *js_ast.EDot:
			if called {
				w.memberCalls = append(w.memberCalls, w.member(d.Name, d.NameLoc, root))
			} else {
				w.read(d.Name, d.NameLoc, root)
			}
			cur, called = d.Target, false
			continue
		case *js_ast.EIndex:
			if s, ok := d.Index.Data.(*js_ast.EString); !ok {
				w.walk(reflect.ValueOf(d.Index))
			} else if name := helpers.UTF16ToString(s.Value); called {
				w.memberCalls = append(w.memberCalls, w.member(name, d.Index.Loc, root))
			} else {
				w.read(name, d.Index.Loc, root)
			}
			cur, called = d.Target, false
			continue
		case *js_ast.ECall:
			if _, global := w.rootOf(d.Target); global == "require" {
				w.loadsComputed(cur.Loc) // a literal argument parses as ERequireString
			}
			for _, a := range d.Args {
				w.walk(reflect.ValueOf(a))
			}
			cur, called = d.Target, true
			continue
		}
		break
	}
	switch root.Data.(type) {
	case *js_ast.EIdentifier, *js_ast.EImportIdentifier, *js_ast.ERequireString:
	default:
		w.walk(reflect.ValueOf(root))
	}
}

func (w *walker) emit(root js_ast.Expr, path []string, at logger.Loc) {
	var r Ref
	switch d := root.Data.(type) {
	case *js_ast.ERequireString:
		r.Specifier = w.spec(d.ImportRecordIndex)
	case *js_ast.EImportIdentifier:
		ref := w.follow(d.Ref)
		if ni, ok := w.tree.NamedImports[ref]; ok {
			r.Specifier = w.spec(ni.ImportRecordIndex)
			if !ni.AliasIsStar {
				path = append([]string{ni.Alias}, path...)
			}
		} else if rec, ok := w.namespaces[ref]; ok {
			r.Specifier = w.spec(rec)
		} else {
			return
		}
	case *js_ast.EIdentifier:
		ref := w.follow(d.Ref)
		if b, ok := w.requires[ref]; ok {
			r.Specifier = w.spec(b.record)
			path = append(append([]string{}, b.path...), path...)
		} else if rec, ok := w.namespaces[ref]; ok {
			r.Specifier = w.spec(rec)
		} else if sym := w.symbol(ref); sym != nil && sym.Kind == ast.SymbolUnbound {
			r.Global = sym.OriginalName
		} else {
			return
		}
	default:
		return
	}
	r.Path = path
	if r.Path == nil {
		r.Path = []string{}
	}
	r.Line, r.Column = w.pos(at)
	w.refs = append(w.refs, r)
}

// rootOf names what a chain root is bound to: a module specifier, a free
// global, or neither (a local or parameter).
func (w *walker) rootOf(root js_ast.Expr) (specifier, global string) {
	switch d := root.Data.(type) {
	case *js_ast.ERequireString:
		return w.spec(d.ImportRecordIndex), ""
	case *js_ast.EImportIdentifier:
		ref := w.follow(d.Ref)
		if ni, ok := w.tree.NamedImports[ref]; ok {
			return w.spec(ni.ImportRecordIndex), ""
		}
		if rec, ok := w.namespaces[ref]; ok {
			return w.spec(rec), ""
		}
	case *js_ast.EIdentifier:
		ref := w.follow(d.Ref)
		if b, ok := w.requires[ref]; ok {
			return w.spec(b.record), ""
		}
		if rec, ok := w.namespaces[ref]; ok {
			return w.spec(rec), ""
		}
		if sym := w.symbol(ref); sym != nil && sym.Kind == ast.SymbolUnbound {
			return "", sym.OriginalName
		}
	}
	return "", ""
}

func (w *walker) spec(rec uint32) string {
	if int(rec) < len(w.tree.ImportRecords) {
		return w.tree.ImportRecords[rec].Path.Text
	}
	return ""
}

// walkValue walks Go values reachable from v (structs, pointers, slices,
// interfaces), calling visit on each; visit returns false to skip children.
// Scopes are skipped: they hold parent pointers (cycles) and no code.
func walkValue(v reflect.Value, visit func(reflect.Value) bool) {
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			walkValue(v.Elem(), visit)
		}
		return
	case reflect.Ptr:
		if v.IsNil() || v.Type() == scopeType {
			return
		}
		walkValue(v.Elem(), visit)
		return
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			walkValue(v.Index(i), visit)
		}
		return
	case reflect.Struct:
		if !visit(v) {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if !f.CanInterface() {
				// Unexported field: walk through an addressable copy is not
				// possible; esbuild's AST nodes use exported fields for code.
				continue
			}
			walkValue(f, visit)
		}
	}
}
