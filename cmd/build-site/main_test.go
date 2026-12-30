package main

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const testBase = "https://example.org/depfuse"

func testConfig(t *testing.T) config {
	t.Helper()
	root := filepath.Join("..", "..")
	return config{
		Symbols: filepath.Join(root, "internal", "reach", "symbols.yaml"),
		Src:     filepath.Join(root, "site"),
		Demo:    filepath.Join(root, "assets", "depfuse-package-express.gif"),
		Out:     t.TempDir(),
		BaseURL: testBase,
	}
}

func build(t *testing.T, c config) {
	t.Helper()
	if _, err := run(c); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, c config, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.Out, filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildIsDeterministic(t *testing.T) {
	a, b := testConfig(t), testConfig(t)
	build(t, a)
	build(t, b)
	for _, p := range []string{"index.html", "usage/index.html", "advisories/index.html", "sitemap.xml", "advisories/symbols.json"} {
		if read(t, a, p) != read(t, b, p) {
			t.Fatalf("%s differs between builds", p)
		}
	}
}

// Every indexable page needs a unique title and description, a canonical URL
// that matches its sitemap entry, social tags and valid JSON-LD.
func TestEveryPageHasSEO(t *testing.T) {
	c := testConfig(t)
	build(t, c)
	locs := regexp.MustCompile(`<loc>([^<]+)</loc>`).FindAllStringSubmatch(read(t, c, "sitemap.xml"), -1)
	if len(locs) < 10 {
		t.Fatalf("sitemap has %d URLs", len(locs))
	}
	titles, descs := map[string]string{}, map[string]string{}
	field := func(page, re string) string {
		m := regexp.MustCompile(re).FindStringSubmatch(page)
		if m == nil {
			return ""
		}
		return m[1]
	}
	for _, l := range locs {
		u := l[1]
		rel := strings.TrimPrefix(u, testBase+"/")
		page := read(t, c, rel+"index.html")
		if got := field(page, `<link rel="canonical" href="([^"]+)">`); got != u {
			t.Errorf("%s: canonical %q", u, got)
		}
		title := field(page, `<title>([^<]+)</title>`)
		desc := html.UnescapeString(field(page, `<meta name="description" content="([^"]+)">`))
		if title == "" || len(title) > 70 {
			t.Errorf("%s: title %q (%d chars)", u, title, len(title))
		}
		if len(desc) < 50 || len([]rune(desc)) > 160 {
			t.Errorf("%s: description %d chars: %q", u, len([]rune(desc)), desc)
		}
		if prev, dup := titles[title]; dup {
			t.Errorf("%s and %s share title %q", u, prev, title)
		}
		if prev, dup := descs[desc]; dup {
			t.Errorf("%s and %s share a description", u, prev)
		}
		titles[title], descs[desc] = u, u
		for _, want := range []string{`<html lang="en">`, `property="og:image" content="` + testBase + `/assets/og.jpg"`,
			`name="twitter:card"`, `<h1`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s lacks %s", u, want)
			}
		}
		if strings.Count(page, "<h1") != 1 {
			t.Errorf("%s: want exactly one <h1>", u)
		}
		ld := field(page, `(?s)<script type="application/ld\+json">(.+?)</script>`)
		var v map[string]any
		if err := json.Unmarshal([]byte(ld), &v); err != nil {
			t.Errorf("%s: JSON-LD: %v", u, err)
		}
		for _, img := range regexp.MustCompile(`<img [^>]*>`).FindAllString(page, -1) {
			if !strings.Contains(img, "alt=") {
				t.Errorf("%s: img without alt: %s", u, img)
			}
		}
	}
	robots := read(t, c, "robots.txt")
	if !strings.Contains(robots, "Sitemap: "+testBase+"/sitemap.xml") {
		t.Errorf("robots.txt = %q", robots)
	}
	if nf := read(t, c, "404.html"); !strings.Contains(nf, `content="noindex"`) {
		t.Error("404 page is indexable")
	}
}

// Old documentation URLs (linked from the README and elsewhere) must still land.
func TestOldDocURLsRedirect(t *testing.T) {
	c := testConfig(t)
	build(t, c)
	for _, r := range redirects {
		page := read(t, c, r.From+"index.html")
		if !strings.Contains(page, `url=`+testBase+"/"+r.To+`"`) {
			t.Errorf("%s does not redirect to %s", r.From, r.To)
		}
		target := strings.SplitN(r.To, "#", 2)[0]
		if _, err := os.Stat(filepath.Join(c.Out, filepath.FromSlash(target), "index.html")); err != nil {
			t.Errorf("%s redirects to missing page %s", r.From, target)
		}
	}
}

// Internal links must resolve to generated files.
func TestInternalLinksResolve(t *testing.T) {
	c := testConfig(t)
	build(t, c)
	href := regexp.MustCompile(`(?:href|src)="(/depfuse/[^"#?]*)`)
	err := filepath.WalkDir(c.Out, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		b, _ := os.ReadFile(path)
		for _, m := range href.FindAllStringSubmatch(string(b), -1) {
			rel := strings.TrimPrefix(m[1], "/depfuse/")
			target := filepath.Join(c.Out, filepath.FromSlash(rel))
			if rel == "" || strings.HasSuffix(rel, "/") {
				target = filepath.Join(target, "index.html")
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to missing %s", strings.TrimPrefix(path, c.Out), m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
