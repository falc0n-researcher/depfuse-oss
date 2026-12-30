package reach

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The usage corpus is every word in the project that could name a package:
// source, configs, docs, CI workflows, Dockerfiles, npm scripts. It backs the
// "is this package loaded at all" check, which must over-match: a package
// whose name, a shorthand of it or one of its commands appears anywhere
// counts as used.

// binaryExts are skipped without reading.
var binaryExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true, ".webp": true, ".avif": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true, ".tar": true, ".jar": true,
	".pdf": true, ".mp3": true, ".mp4": true, ".mov": true, ".webm": true, ".wav": true,
	".wasm": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true, ".pyc": true, ".class": true, ".o": true,
	".db": true, ".sqlite": true, ".bin": true,
}

// dataExts are files an app can read a module name from.
var dataExts = map[string]bool{".json": true, ".jsonc": true, ".json5": true, ".yaml": true, ".yml": true, ".toml": true}

// dependencySections are package.json fields that declare packages; naming a
// package there is not using it.
var dependencySections = []string{
	"name", "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
	"bundleDependencies", "bundledDependencies", "peerDependenciesMeta", "overrides", "resolutions", "pnpm",
}

// secretFile reports files that may hold secrets; they are never read.
func secretFile(name string) bool {
	n := strings.ToLower(name)
	return n == ".env" || strings.HasPrefix(n, ".env.") || n == ".npmrc" || strings.HasSuffix(n, ".pem") || strings.HasSuffix(n, ".key")
}

// addCorpusFile tokenizes one file into the usage corpus. Files too large to
// read are listed in corpusLarge and searched on demand.
func (idx *Index) addCorpusFile(path, rel, name string) {
	if secretFile(name) || lockfileNames[name] || binaryExts[strings.ToLower(filepath.Ext(name))] {
		return
	}
	data, err := readCapped(path)
	if err != nil {
		idx.corpusLarge = append(idx.corpusLarge, path)
		return
	}
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return // binary
	}
	if name == "package.json" {
		data = withoutDependencySections(data)
	}
	addTokens(idx.corpus, string(data))
	if dataExts[strings.ToLower(filepath.Ext(name))] && name != "package.json" && rel != "" {
		words := map[string]bool{}
		addTokens(words, string(data))
		for w := range words {
			if _, seen := idx.dataWords[w]; !seen {
				idx.dataWords[w] = rel
			}
		}
	}
}

func withoutDependencySections(data []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil {
		return data
	}
	for _, k := range dependencySections {
		delete(m, k)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return data
	}
	return out
}

// addRepoExtras adds CI and container files at the top of the enclosing git
// repository when the scan root is below it: a workflow there can run a
// command from this project's node_modules.
func (idx *Index) addRepoExtras() {
	top := gitTop(idx.Root)
	if top == "" || top == idx.Root {
		return
	}
	entries, err := os.ReadDir(top)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			idx.addCorpusFile(filepath.Join(top, e.Name()), "", e.Name())
		}
	}
	_ = filepath.WalkDir(filepath.Join(top, ".github"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			idx.addCorpusFile(p, "", d.Name())
		}
		return nil
	})
}

func gitTop(dir string) string {
	for i := 0; i < 32; i++ {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
	return ""
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '@' || c == '.' || c == '_' || c == '/' || c == '-'
}

// maxNameLength is the longest package name npm accepts.
const maxNameLength = 214

// addTokens adds every word of text that could name a package or command:
// each "/"-separated segment, each "@scope/name" pair, and each of those cut
// at a ".", so "node_modules/.bin/tsc", "plugin:react/recommended" and
// "vite.config.ts" yield "tsc", "react" and "vite".
func addTokens(set map[string]bool, text string) {
	add := func(s string) {
		s = strings.Trim(s, ".-_")
		if s == "" {
			return
		}
		set[s] = true
		// No name is longer, and without the bound a long "a.b.b.b" costs
		// quadratic time and memory.
		for j := 1; j < len(s) && j <= maxNameLength; j++ {
			if s[j] == '.' {
				set[s[:j]] = true
			}
		}
	}
	for i := 0; i < len(text); {
		if !isTokenChar(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isTokenChar(text[j]) {
			j++
		}
		segs := strings.Split(text[i:j], "/")
		for k, s := range segs {
			add(s)
			if k+1 < len(segs) && strings.HasPrefix(s, "@") {
				add(s + "/" + segs[k+1])
			}
		}
		i = j
	}
}

// packageWords are the words that name pkg in a config or command: the name
// itself and the shorthands plugin systems accept. Rather than list every
// tool's rules, any leading "<tool>-" segment may be dropped and any
// "<kind>-" prefix too: "eslint-plugin-react" as "plugin-react" or "react",
// "jest-environment-jsdom" as "jsdom", "@babel/preset-env" as "@babel/env"
// or "env", "@scope/eslint-plugin" as "@scope". Over-matching only keeps more
// packages loaded.
func packageWords(pkg string) []string {
	scope, base := "", pkg
	if strings.HasPrefix(pkg, "@") {
		if i := strings.Index(pkg, "/"); i > 0 {
			scope, base = pkg[:i], pkg[i+1:]
		}
	}
	seen := map[string]bool{}
	var words []string
	add := func(w string) {
		if w != "" && !seen[w] {
			seen[w] = true
			words = append(words, w)
		}
	}
	add(pkg)
	if scope != "" {
		add(base)
		for _, kind := range []string{"plugin", "preset", "config"} {
			if base == kind || strings.HasSuffix(base, "-"+kind) {
				add(scope) // "@scope/eslint-plugin" is "@scope"
			}
		}
	}
	parts := strings.Split(base, "-")
	for i := 1; i < len(parts); i++ {
		rest := strings.Join(parts[i:], "-")
		add(rest)
		if scope != "" {
			add(scope + "/" + rest)
		}
	}
	return words
}

// autoLoadedPrefixes name package families that their tool loads by scanning
// node_modules, with no config naming them (karma's default "karma-*",
// load-grunt-tasks, gulp-load-plugins, prettier 2 plugins).
var autoLoadedPrefixes = []string{"karma-", "grunt-", "gulp-", "prettier-plugin-", "@prettier/plugin-"}

func autoLoaded(pkg string) bool {
	for _, p := range autoLoadedPrefixes {
		if strings.HasPrefix(pkg, p) {
			return true
		}
	}
	return false
}
