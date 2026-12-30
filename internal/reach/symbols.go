package reach

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed symbols.yaml
var embeddedSymbols []byte

// Trigger is one way app code can reach an advisory's vulnerable code.
// Exactly one field is set.
type Trigger struct {
	// Export is a member of the package's root export: "template" matches
	// `_.template`, `{ template }` and `require("lodash").template`.
	// "." means the module itself is called: `require("path-to-regexp")(p)`.
	Export string `yaml:"export,omitempty"`
	// Module is a deep import that is itself vulnerable: "lodash/template".
	Module string `yaml:"module,omitempty"`
	// Method is a method on objects the package returns (`$(x).html()`,
	// `res.redirect()`). Receivers are not traced through variables, so any
	// `.method(` call in the project counts once the package is in use.
	Method string `yaml:"method,omitempty"`
	// File is a glob (relative to the project root) whose presence reaches
	// the vulnerable code, e.g. a Next.js "middleware.ts".
	File string `yaml:"file,omitempty"`
	// Bin is a command the package installs whose use reaches the vulnerable
	// code: an npm script that runs it (`vitest`, `npx vitest`) is a hit.
	Bin string `yaml:"bin,omitempty"`
	// Always means any use of the package reaches the vulnerable code.
	Always bool `yaml:"always,omitempty"`
}

// Entry is the curated vulnerable-symbol data for one advisory.
type Entry struct {
	ID       string    `yaml:"id"`
	Aliases  []string  `yaml:"aliases,omitempty"`
	Package  string    `yaml:"package"`
	Title    string    `yaml:"title"`
	Source   string    `yaml:"source"`
	Globals  []string  `yaml:"globals,omitempty"`
	Triggers []Trigger `yaml:"triggers"`
	Note     string    `yaml:"note,omitempty"`
	// SafeCallers are dependent packages the advisory itself states are not
	// affected (e.g. jsonwebtoken for a jws createVerify() flaw). Their use of
	// the package does not keep the finding potentially reachable. Only add a
	// package here when the advisory text says so, and quote it in Note.
	SafeCallers []string `yaml:"safeCallers,omitempty"`
}

// as returns the entry for a package imported under another name.
func (e *Entry) as(name string) *Entry {
	if e == nil || name == e.Package {
		return e
	}
	c := *e
	c.Package = name
	c.Triggers = append([]Trigger(nil), e.Triggers...)
	for i, t := range c.Triggers {
		if t.Module != "" {
			c.Triggers[i].Module = name + strings.TrimPrefix(t.Module, e.Package)
		}
	}
	return &c
}

// unsafeDependents drops dependents the entry lists as safe callers.
func (e *Entry) unsafeDependents(deps []string) []string {
	if e == nil || len(e.SafeCallers) == 0 {
		return deps
	}
	var out []string
	for _, d := range deps {
		if !contains(e.SafeCallers, d) {
			out = append(out, d)
		}
	}
	return out
}

// Symbols is the curated dataset.
type Symbols struct {
	Version    string  `yaml:"version"`
	Advisories []Entry `yaml:"advisories"`

	hash  string
	byKey map[string]*Entry // package + "|" + upper-case advisory id
}

// LoadSymbols parses curated symbol data and validates every entry.
func LoadSymbols(data []byte) (*Symbols, error) {
	var s Symbols
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse symbols: %w", err)
	}
	if s.Version == "" {
		return nil, fmt.Errorf("symbols: version is required")
	}
	sum := sha256.Sum256(data)
	s.hash = hex.EncodeToString(sum[:])
	s.byKey = map[string]*Entry{}
	for i := range s.Advisories {
		e := &s.Advisories[i]
		if e.ID == "" || e.Package == "" || e.Source == "" {
			return nil, fmt.Errorf("symbols entry %d: id, package and source are required", i)
		}
		if len(e.SafeCallers) > 0 && e.Note == "" {
			return nil, fmt.Errorf("symbols %s: safeCallers needs a note quoting the advisory", e.ID)
		}
		if len(e.Triggers) == 0 {
			return nil, fmt.Errorf("symbols %s: at least one trigger is required", e.ID)
		}
		for j, t := range e.Triggers {
			n := 0
			for _, set := range []bool{t.Export != "", t.Module != "", t.Method != "", t.File != "", t.Bin != "", t.Always} {
				if set {
					n++
				}
			}
			if n != 1 {
				return nil, fmt.Errorf("symbols %s trigger %d: exactly one of export, module, method, file, bin, always must be set", e.ID, j)
			}
			if t.Module != "" && !strings.HasPrefix(t.Module, e.Package+"/") {
				return nil, fmt.Errorf("symbols %s trigger %d: module %q must be under package %s", e.ID, j, t.Module, e.Package)
			}
		}
		for _, id := range append([]string{e.ID}, e.Aliases...) {
			key := e.Package + "|" + strings.ToUpper(id)
			if _, dup := s.byKey[key]; dup {
				return nil, fmt.Errorf("symbols: duplicate entry for %s %s", e.Package, id)
			}
			s.byKey[key] = e
		}
	}
	return &s, nil
}

// DefaultSymbols returns the curated data embedded in the binary.
func DefaultSymbols() (*Symbols, error) { return LoadSymbols(embeddedSymbols) }

// Hash is the sha256 of the data the symbols were loaded from.
func (s *Symbols) Hash() string { return s.hash }

// Lookup finds the entry for pkg under any of the advisory ids.
func (s *Symbols) Lookup(pkg string, ids ...string) *Entry {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if e, ok := s.byKey[pkg+"|"+strings.ToUpper(id)]; ok {
			return e
		}
	}
	return nil
}

// Describe renders a trigger as a human-readable symbol.
func (t Trigger) Describe(pkg string) string {
	switch {
	case t.Export == ".":
		return pkg + "()"
	case t.Export != "":
		return pkg + "." + t.Export
	case t.Module != "":
		return t.Module
	case t.Method != "":
		return "." + t.Method + "()"
	case t.File != "":
		return "file " + t.File
	case t.Bin != "":
		return "command " + t.Bin
	default:
		return pkg + " (any use)"
	}
}

// SymbolNames lists every trigger of e as a symbol string.
func (e *Entry) SymbolNames() []string {
	out := make([]string, 0, len(e.Triggers))
	for _, t := range e.Triggers {
		out = append(out, t.Describe(e.Package))
	}
	return out
}

// hasBin reports whether the entry curates the package's commands. Without
// that, a script running a command named like the package is not ruled out.
func (e *Entry) hasBin() bool {
	for _, t := range e.Triggers {
		if t.Bin != "" {
			return true
		}
	}
	return false
}
