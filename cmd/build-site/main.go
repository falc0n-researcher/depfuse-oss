// Command build-site generates the Depfuse website: the documentation and
// the advisory coverage pages (a searchable list of the curated vulnerable
// functions the scanner uses). The output is plain static files with no
// server, database or tracking; search runs in the browser.
//
// Usage:
//
//	go run ./cmd/build-site                                   # writes site/_site
//	go run ./cmd/build-site -base-url http://localhost:8765   # local preview
//
// Inputs:
//
//	site/templates/*.html                page templates (layout.html is the shell)
//	site/static/*                        stylesheet, icons and images, served at assets/
//	internal/reach/symbols.yaml          curated vulnerable-symbol data
//	assets/depfuse-package-express.gif   terminal demo, served as assets/demo.gif
//
// Output is deterministic: the same inputs give the same bytes.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/reach"
)

const repoURL = "https://github.com/falc0n-researcher/depfuse-oss"

type config struct {
	Symbols, Src, Demo, Out, BaseURL string
}

func main() {
	var c config
	flag.StringVar(&c.Symbols, "symbols", filepath.Join("internal", "reach", "symbols.yaml"), "curated symbol data")
	flag.StringVar(&c.Src, "src", "site", "directory holding templates/ and static/")
	flag.StringVar(&c.Demo, "demo", filepath.Join("assets", "depfuse-package-express.gif"), "terminal demo GIF (optional)")
	flag.StringVar(&c.Out, "out", filepath.Join("site", "_site"), "output directory")
	flag.StringVar(&c.BaseURL, "base-url", "https://falc0n-researcher.github.io/depfuse-oss", "absolute URL the site is served from")
	flag.Parse()

	n, err := run(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Printf("site: %d pages -> %s\n", n, c.Out)
}

// ---- data model -------------------------------------------------------------

type trigger struct{ Kind, Value string }

type advisory struct {
	ID, Package, Title, Source, Note string
	Aliases, Globals, SafeCallers    []string
	Triggers                         []trigger
	Links                            []link
	Search                           string
}

type link struct{ Label, URL string }

// page is one generated HTML page. Path is relative to the site root and ends
// in "/" (written as Path/index.html) or is a file name such as "404.html".
type page struct {
	Path, Template                          string
	Title, Heading, Description, Nav, Blurb string
	OGType                                  string
	URL                                     string
	NoIndex                                 bool
	JSONLD                                  template.JS
	Prev, Next                              *page
	A                                       *advisory
}

type site struct {
	BaseURL, Repo, CSSHash      string
	SymbolsVersion, SymbolsHash string
	Advisories                  []advisory
	Packages                    int
	Docs                        []*page
}

// redirects keeps the old documentation URLs working.
var redirects = []struct{ From, To, Heading string }{
	{"installation/", "install/", "Install"},
	{"run-a-scan/", "usage/#scan", "Usage"},
	{"commands/", "usage/", "Usage"},
	{"ci/", "usage/#ci", "Usage: gate CI"},
	{"lockfiles/", "usage/#lockfiles", "Usage: lockfiles"},
	{"decision-memory/", "usage/#decisions", "Usage: decisions"},
	{"methodology/", "how-it-works/", "How it works"},
	{"evidence-levels/", "how-it-works/#evidence", "How it works: exploit evidence"},
	{"intelligence-sources/", "how-it-works/#sources", "How it works: sources"},
}

// ---- build --------------------------------------------------------------------

func run(c config) (int, error) {
	base, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return 0, fmt.Errorf("-base-url %q: want an absolute URL", c.BaseURL)
	}
	baseURL := base.String()
	basePath := strings.TrimSuffix(base.Path, "/") + "/"

	raw, err := os.ReadFile(c.Symbols)
	if err != nil {
		return 0, err
	}
	syms, err := reach.LoadSymbols(raw)
	if err != nil {
		return 0, err
	}
	css, err := os.ReadFile(filepath.Join(c.Src, "static", "site.css"))
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(css)
	s := &site{BaseURL: baseURL, Repo: repoURL, CSSHash: hex.EncodeToString(sum[:4]),
		SymbolsVersion: syms.Version, SymbolsHash: syms.Hash()}

	pkgs := map[string]bool{}
	for _, e := range syms.Advisories {
		a := advisory{
			ID: e.ID, Package: e.Package, Title: e.Title, Source: e.Source,
			Note: strings.TrimSpace(e.Note), Aliases: e.Aliases,
			Globals: e.Globals, SafeCallers: e.SafeCallers,
		}
		for _, t := range e.Triggers {
			a.Triggers = append(a.Triggers, describe(t))
		}
		a.Links = linksFor(e)
		terms := []string{e.ID, e.Package, e.Title}
		terms = append(terms, e.Aliases...)
		for _, t := range a.Triggers {
			terms = append(terms, t.Value)
		}
		a.Search = strings.ToLower(strings.Join(terms, " "))
		s.Advisories = append(s.Advisories, a)
		pkgs[e.Package] = true
	}
	sort.Slice(s.Advisories, func(i, j int) bool {
		if s.Advisories[i].Package != s.Advisories[j].Package {
			return s.Advisories[i].Package < s.Advisories[j].Package
		}
		return s.Advisories[i].ID < s.Advisories[j].ID
	})
	s.Packages = len(pkgs)

	pages := buildPages(s)

	shell, err := template.New("").Funcs(template.FuncMap{
		"join": strings.Join,
		"inc":  func(i int) int { return i + 1 },
	}).ParseFiles(filepath.Join(c.Src, "templates", "layout.html"))
	if err != nil {
		return 0, err
	}

	if err := os.RemoveAll(c.Out); err != nil {
		return 0, err
	}
	for _, p := range pages {
		p.URL = baseURL + "/" + p.Path
		if p.Path == "" {
			p.URL = baseURL + "/"
		}
	}
	for _, p := range pages {
		t, err := shell.Clone()
		if err != nil {
			return 0, err
		}
		if _, err := t.ParseFiles(filepath.Join(c.Src, "templates", p.Template)); err != nil {
			return 0, err
		}
		p.JSONLD = jsonLD(s, p)
		data := map[string]any{"Site": s, "Page": p, "Base": basePath, "A": p.A}
		if err := render(t, "layout", outPath(c.Out, p.Path), data); err != nil {
			return 0, fmt.Errorf("%s: %w", p.Template, err)
		}
	}

	rt, err := template.ParseFiles(filepath.Join(c.Src, "templates", "redirect.html"))
	if err != nil {
		return 0, err
	}
	for _, r := range redirects {
		target := baseURL + "/" + r.To
		canon := strings.SplitN(target, "#", 2)[0]
		if err := render(rt, "redirect", outPath(c.Out, r.From),
			map[string]string{"Target": target, "URL": canon, "Heading": r.Heading}); err != nil {
			return 0, err
		}
	}

	// Sitemap: every indexable page.
	var sm strings.Builder
	sm.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	sm.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range pages {
		if !p.NoIndex {
			fmt.Fprintf(&sm, "  <url><loc>%s</loc></url>\n", template.HTMLEscapeString(p.URL))
		}
	}
	sm.WriteString("</urlset>\n")
	manifest, _ := json.MarshalIndent(map[string]any{
		"name": "Depfuse", "short_name": "Depfuse", "start_url": basePath,
		"display": "standalone", "background_color": "#f6f1e9", "theme_color": "#f6f1e9",
		"icons": []map[string]string{
			{"src": basePath + "assets/icon-192.png", "sizes": "192x192", "type": "image/png"},
			{"src": basePath + "assets/icon-512.png", "sizes": "512x512", "type": "image/png"},
		},
	}, "", "  ")
	dataset, err := json.MarshalIndent(map[string]any{
		"version": syms.Version, "sha256": syms.Hash(), "advisories": syms.Advisories,
	}, "", "  ")
	if err != nil {
		return 0, err
	}
	files := map[string][]byte{
		"sitemap.xml":             []byte(sm.String()),
		"robots.txt":              []byte("User-agent: *\nAllow: /\n\nSitemap: " + baseURL + "/sitemap.xml\n"),
		"site.webmanifest":        append(manifest, '\n'),
		".nojekyll":               nil,
		"advisories/symbols.yaml": raw,
		"advisories/symbols.json": dataset,
	}
	for name, b := range files {
		if err := writeFile(filepath.Join(c.Out, name), b); err != nil {
			return 0, err
		}
	}

	static, err := os.ReadDir(filepath.Join(c.Src, "static"))
	if err != nil {
		return 0, err
	}
	for _, f := range static {
		if f.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(c.Src, "static", f.Name()))
		if err != nil {
			return 0, err
		}
		if err := writeFile(filepath.Join(c.Out, "assets", f.Name()), b); err != nil {
			return 0, err
		}
	}
	if b, err := os.ReadFile(c.Demo); err == nil {
		if err := writeFile(filepath.Join(c.Out, "assets", "demo.gif"), b); err != nil {
			return 0, err
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	return len(pages), nil
}

func buildPages(s *site) []*page {
	home := &page{Path: "", Template: "home.html", Nav: "home", OGType: "website",
		Title:       "Depfuse: npm CVE triage by reachability and exploit evidence",
		Heading:     "Depfuse: fix the dependency CVEs that can actually hurt you",
		Description: "Open-source npm scanner that flags only the dependency CVEs your code reaches and attackers exploit, with call paths and cited exploit evidence."}
	docs := []*page{
		{Path: "install/", Template: "install.html", Heading: "Install",
			Blurb:       "One Go binary or a Docker image. The first scan works offline.",
			Title:       "Install Depfuse · npm vulnerability scanner",
			Description: "Install the Depfuse CLI with go install, from source or with Docker, fetch the exploit-intelligence feeds, and pin a snapshot for CI or offline use."},
		{Path: "usage/", Template: "usage.html", Heading: "Usage",
			Blurb:       "Scans, output formats, CI gating, lockfiles and accepted risk.",
			Title:       "Usage: scans, CI gating and lookups · Depfuse",
			Description: "Scan npm projects, export JSON, SARIF, HTML or OpenVEX, look up a package or CVE, fail CI on exploitable findings and track accepted risk."},
		{Path: "how-it-works/", Template: "how-it-works.html", Heading: "How it works",
			Blurb:       "Five deterministic steps from lockfile to verdict.",
			Title:       "How Depfuse decides: reachability plus exploit evidence",
			Description: "How Depfuse turns a lockfile into FIX NOW, REVIEW or SUPPRESSED: OSV matching, tier-2 reachability in app code, P0–P4 exploit evidence and sources."},
		{Path: "limitations/", Template: "limitations.html", Heading: "Limitations",
			Blurb:       "What stays open, what Depfuse cannot see, and what it never does.",
			Title:       "Limitations: what Depfuse cannot prove or see · Depfuse",
			Description: "Which npm findings Depfuse leaves open and why, what it cannot see (malware with no advisory yet, git dependencies), and what it never does with your code."},
	}
	for i, d := range docs {
		d.Nav, d.OGType = "docs", "article"
		if i > 0 {
			d.Prev = docs[i-1]
		}
		if i+1 < len(docs) {
			d.Next = docs[i+1]
		}
	}
	s.Docs = docs

	coverage := &page{Path: "advisories/", Template: "advisories.html", Nav: "advisories", OGType: "website",
		Heading:     "Advisory coverage",
		Title:       "npm advisories mapped to vulnerable functions · Depfuse",
		Description: fmt.Sprintf("Search the %d npm advisories Depfuse maps by hand to the functions that reach the vulnerable code. Only these can be suppressed as not reached.", len(s.Advisories))}
	pages := append([]*page{home}, docs...)
	pages = append(pages, coverage)
	for i := range s.Advisories {
		a := &s.Advisories[i]
		pages = append(pages, &page{
			Path: "advisories/" + a.ID + "/", Template: "advisory.html", Nav: "advisories", OGType: "article",
			Title:       advisoryTitle(a),
			Heading:     a.Title,
			Description: clip(fmt.Sprintf("%s in %s (%s). The entry points that reach the vulnerable code, with advisory sources.", strings.TrimRight(a.Title, "."), a.Package, a.ID), 160),
			A:           a,
		})
	}
	pages = append(pages, &page{Path: "404.html", Template: "404.html", Nav: "", OGType: "website", NoIndex: true,
		Title: "Page not found · Depfuse", Heading: "Page not found",
		Description: "This page does not exist. Find the Depfuse docs and the advisory coverage list from here."})
	return pages
}

// jsonLD returns the page's schema.org description.
func jsonLD(s *site, p *page) template.JS {
	website := map[string]any{"@type": "WebSite", "@id": s.BaseURL + "/#website", "name": "Depfuse", "url": s.BaseURL + "/"}
	crumbs := func(items ...[2]string) map[string]any {
		var list []map[string]any
		for i, it := range items {
			list = append(list, map[string]any{"@type": "ListItem", "position": i + 1, "name": it[0], "item": it[1]})
		}
		return map[string]any{"@type": "BreadcrumbList", "itemListElement": list}
	}
	home := [2]string{"Home", s.BaseURL + "/"}
	var graph []any
	switch {
	case p.NoIndex:
		return ""
	case p.Path == "":
		website["description"] = p.Description
		graph = append(graph, website, map[string]any{
			"@type": "SoftwareApplication", "name": "Depfuse", "url": s.BaseURL + "/",
			"description":         p.Description,
			"applicationCategory": "SecurityApplication", "operatingSystem": "macOS, Linux, Windows",
			"license":             "https://opensource.org/licenses/MIT",
			"isAccessibleForFree": true,
			"offers":              map[string]any{"@type": "Offer", "price": "0", "priceCurrency": "USD"},
			"sameAs":              []string{s.Repo},
		})
	case p.Nav == "docs":
		graph = append(graph, map[string]any{
			"@type": "TechArticle", "headline": p.Heading, "description": p.Description, "url": p.URL,
			"isPartOf": map[string]string{"@id": s.BaseURL + "/#website"}, "inLanguage": "en",
		}, crumbs(home, [2]string{"Docs", s.BaseURL + "/install/"}, [2]string{p.Heading, p.URL}))
	case p.A != nil:
		graph = append(graph, map[string]any{
			"@type": "TechArticle", "headline": p.Heading, "description": p.Description, "url": p.URL,
			"about":    map[string]any{"@type": "Thing", "name": p.A.ID, "alternateName": p.A.Aliases},
			"isPartOf": map[string]string{"@id": s.BaseURL + "/#website"}, "inLanguage": "en",
		}, crumbs(home, [2]string{"Advisories", s.BaseURL + "/advisories/"}, [2]string{p.A.ID, p.URL}))
	case p.Path == "advisories/":
		graph = append(graph, map[string]any{
			"@type": "Dataset", "name": "Depfuse vulnerable-function dataset for npm",
			"description": fmt.Sprintf("%d npm security advisories mapped by hand to the package entry points that reach the vulnerable code, with sources.", len(s.Advisories)),
			"url":         p.URL, "version": s.SymbolsVersion, "license": "https://opensource.org/licenses/MIT",
			"isAccessibleForFree": true,
			"keywords":            []string{"npm", "vulnerability", "reachability", "CVE", "software supply chain"},
			"creator":             map[string]string{"@type": "Organization", "name": "Depfuse contributors", "url": s.Repo},
			"distribution": []map[string]string{
				{"@type": "DataDownload", "encodingFormat": "application/yaml", "contentUrl": s.BaseURL + "/advisories/symbols.yaml"},
				{"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": s.BaseURL + "/advisories/symbols.json"},
			},
		}, crumbs(home, [2]string{p.Heading, p.URL}))
	default:
		graph = append(graph, map[string]any{
			"@type": "WebPage", "name": p.Heading, "description": p.Description, "url": p.URL,
			"isPartOf": map[string]string{"@id": s.BaseURL + "/#website"}, "inLanguage": "en",
		})
	}
	b, _ := json.Marshal(map[string]any{"@context": "https://schema.org", "@graph": graph})
	// Keep "</script>" out of the script element.
	return template.JS(strings.ReplaceAll(string(b), "</", `<\/`))
}

// advisoryTitle names the advisory by its CVE when it has one (what people
// search for), and drops suffixes until the title fits search results.
func advisoryTitle(a *advisory) string {
	id := a.ID
	for _, al := range a.Aliases {
		if strings.HasPrefix(al, "CVE-") {
			id = al
			break
		}
	}
	for _, t := range []string{
		id + " in " + a.Package + ": vulnerable functions · Depfuse",
		id + " in " + a.Package + ": vulnerable functions",
		id + " in " + a.Package + " · Depfuse",
	} {
		if len([]rune(t)) <= 65 {
			return t
		}
	}
	return id + " in " + a.Package
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := strings.LastIndex(string(r[:n-1]), " ")
	if cut < 0 {
		cut = len(string(r[:n-1]))
	}
	return strings.TrimRight(string(r[:n-1])[:cut], " ,.;:") + "…"
}

func outPath(out, p string) string {
	if p == "" || strings.HasSuffix(p, "/") {
		return filepath.Join(out, filepath.FromSlash(p), "index.html")
	}
	return filepath.Join(out, filepath.FromSlash(p))
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func render(t *template.Template, name, path string, data any) error {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	return writeFile(path, buf.Bytes())
}

func describe(t reach.Trigger) trigger {
	switch {
	case t.Export == ".":
		return trigger{"module called", "require(pkg)(…)"}
	case t.Export != "":
		return trigger{"export", t.Export}
	case t.Module != "":
		return trigger{"deep import", t.Module}
	case t.Method != "":
		return trigger{"method", "." + t.Method + "()"}
	case t.File != "":
		return trigger{"project file", t.File}
	case t.Bin != "":
		return trigger{"command", t.Bin}
	default:
		return trigger{"any import", "import of the package"}
	}
}

func linksFor(e reach.Entry) []link {
	ls := []link{{"Advisory", e.Source}, {"OSV", "https://osv.dev/vulnerability/" + e.ID}}
	for _, a := range e.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			ls = append(ls, link{"NVD " + a, "https://nvd.nist.gov/vuln/detail/" + a})
		}
	}
	ls = append(ls, link{"npm", "https://www.npmjs.com/package/" + e.Package})
	return ls
}
