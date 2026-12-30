package reach

import (
	"bytes"
	_ "embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// Some advisories affect only projects that meet a condition the advisory
// states, such as a dev server exposed to the network. The check answers met,
// not met or unknown, and only "not met" can lower a verdict, so everything
// the reading below cannot settle is unknown.

//go:embed conditions.yaml
var embeddedConditions []byte

const conditionViteExposed = "vite-dev-server-exposed"

// maxConditionFileBytes bounds the files searched for launch commands. It is
// larger than the parse limit because the search is a plain text match.
const maxConditionFileBytes = 32 << 20

type conditionEntry struct {
	ID         string `yaml:"id"`
	Package    string `yaml:"package"`
	Advisories []struct {
		ID  string `yaml:"id"`
		CVE string `yaml:"cve"`
	} `yaml:"advisories"`
}

// Conditions maps advisories to the condition they state.
type Conditions struct {
	Version string
	byID    map[string]conditionRef // package + "\x00" + advisory id
}

type conditionRef struct{ condition, ghsa string }

// DefaultConditions loads the embedded condition data.
func DefaultConditions() (*Conditions, error) {
	var f struct {
		Version    string           `yaml:"version"`
		Conditions []conditionEntry `yaml:"conditions"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(embeddedConditions))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("conditions.yaml: %w", err)
	}
	c := &Conditions{Version: f.Version, byID: map[string]conditionRef{}}
	for _, e := range f.Conditions {
		if e.ID != conditionViteExposed {
			return nil, fmt.Errorf("conditions.yaml: no check for condition %q", e.ID)
		}
		for _, a := range e.Advisories {
			if !strings.HasPrefix(a.ID, "GHSA-") || !strings.HasPrefix(a.CVE, "CVE-") {
				return nil, fmt.Errorf("conditions.yaml: bad advisory %q / %q", a.ID, a.CVE)
			}
			for _, id := range []string{a.ID, a.CVE} {
				key := e.Package + "\x00" + id
				if _, dup := c.byID[key]; dup {
					return nil, fmt.Errorf("conditions.yaml: %s listed twice", id)
				}
				c.byID[key] = conditionRef{condition: e.ID, ghsa: a.ID}
			}
		}
	}
	return c, nil
}

func (c *Conditions) lookup(pkg string, m models.CveMatch) (conditionRef, bool) {
	for _, id := range append([]string{m.GHSAID, m.OSVID, m.CVEID}, m.Aliases...) {
		if ref, ok := c.byID[pkg+"\x00"+id]; ok {
			return ref, true
		}
	}
	return conditionRef{}, false
}

// ConditionChecker checks advisory conditions against one project. The
// project is read once, and only if some finding needs it.
type ConditionChecker struct {
	Data *Conditions
	Root string // project directory
	Repo string // directory the scan was given; the git repository around Root wins

	vite *exposure
}

// Check returns the condition the advisory states and whether the project
// meets it, or nil when the advisory states none that depfuse checks.
func (cc *ConditionChecker) Check(c models.Component, m models.CveMatch) *models.AdvisoryCondition {
	ref, ok := cc.Data.lookup(c.Name, m)
	if !ok {
		return nil
	}
	out := &models.AdvisoryCondition{
		ID:     ref.condition,
		Text:   "the Vite dev server is exposed to the network (--host or server.host)",
		Source: "https://github.com/advisories/" + ref.ghsa,
	}
	if cc.vite == nil {
		cc.vite = scanViteExposure(cc.Root, cc.Repo)
	}
	e := *cc.vite
	// Reasons that depend on the installed copy rather than the project.
	if e.status == models.ConditionNotMet {
		if why := viteCopyUnknown(c); why != "" {
			e = exposure{status: models.ConditionUnknown, detail: why}
		}
	}
	out.Status, out.Detail, out.File, out.Line = e.status, e.detail, e.file, e.line
	return out
}

type exposure struct {
	status models.ConditionStatus
	detail string
	file   string // relative to the project root; may start with "../"
	line   int
}

// viteCopyUnknown says why the project's own files cannot settle whether this
// copy of vite is exposed: an old default, or another tool that starts it.
func viteCopyUnknown(c models.Component) string {
	major, _, _ := strings.Cut(c.Version, ".")
	if n, err := strconv.Atoi(major); err != nil || n < 3 {
		return fmt.Sprintf("vite %s may listen on every interface by default", c.Version)
	}
	if !c.DependentsKnown {
		return "the lockfile does not show which packages start vite"
	}
	for _, d := range c.Dependents {
		if !startsNoServer(d) {
			return d + " depends on vite and may start its dev server with its own settings"
		}
	}
	return ""
}

// startsNoServer lists packages that depend on vite without starting a dev
// server a user would expose: plugins, and vitest, whose own `--host` and
// `host` settings the project search covers.
func startsNoServer(pkg string) bool {
	switch pkg {
	case "vitest", "vite-node", "@tailwindcss/vite", "vite-tsconfig-paths":
		return true
	}
	base := pkg[strings.LastIndex(pkg, "/")+1:]
	return strings.HasPrefix(pkg, "@vitejs/plugin-") || strings.HasPrefix(pkg, "@vitest/") || strings.HasPrefix(base, "vite-plugin-")
}

var (
	viteConfigName = regexp.MustCompile(`(?i)vite(st)?[\w.-]*\.config\.[cm]?[jt]s$|vite(st)?\.config[\w.-]*\.[cm]?[jt]s$`)
	hostFlag       = regexp.MustCompile(`--(?:[\w-]+\.)?host(?:[^\w-]|$)`)
	// loopbackFlag is a --host whose literal value keeps the server local.
	loopbackFlag = regexp.MustCompile(`--(?:[\w-]+\.)?host["']?(?:\s*[=,]\s*|\s+)["']?(?:localhost|127\.0\.0\.1|::1|\[::1\]|false)(?:["'\s,;&|)\]` + "`" + `]|$)`)
	launcher     = regexp.MustCompile(`(?i)(?:^|[^\w@/.-])(?:vite|vitest|npm|pnpm|yarn|npx|bunx?|vp)(?:[^\w./-]|$)|\.bin/vite`)
	previewOnly  = regexp.MustCompile(`(?i)\bpreview\b`)
	devWord      = regexp.MustCompile(`(?i)\b(?:dev|start|serve|develop)\b`)
	otherServer  = regexp.MustCompile(`(?i)\b(?:uvicorn|gunicorn|hypercorn|flask|fastapi|streamlit|django|jupyter|mlflow|ollama|docker|psql|mysql|redis-cli|rails|php|add_argument)\b`)
	viteVariable = regexp.MustCompile(`(?:^|[^\w@/.-])vite(?:\s+(?:dev|serve))?(?:\s+[^\s;&|]+)*\s+["']?\$`)
	viteConfFlag = regexp.MustCompile(`(?:^|[^\w@/.-])vite\s(?:[^;&|\n]*\s)?(?:-c|--config)[\s=]`)
	createServer = regexp.MustCompile(`\bcreateServer\b`)
	viteImport   = regexp.MustCompile(`(?:from|import|require)\s*\(?\s*["']vite["']`)

	hostLiteral = regexp.MustCompile(`(?i)["']?\bhost["']?\s*:\s*(true|["'](?:0\.0\.0\.0|::)["'])`)
	hostLocal   = regexp.MustCompile(`(?i)["']?\bhost["']?\s*:\s*(?:false|undefined|["'](?:127\.0\.0\.1|::1|localhost)["'])`)
	relImport   = regexp.MustCompile(`(?:from|import|require)\s*\(?\s*["']\.`)
	serverWord  = regexp.MustCompile(`\bserver\b`)
	serverLit   = regexp.MustCompile(`\bserver["']?\s*:\s*\{`)
	urlLiteral  = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'` + "`" + `]*`)
)

// scanViteExposure reads the project's vite configs and every text file of
// the repository around it for a dev server exposed to the network.
func scanViteExposure(root, repo string) *exposure {
	top := gitTop(root)
	if top == "" {
		top = root
		if rel, err := filepath.Rel(repo, root); repo != "" && err == nil && !escapes(rel) {
			top = repo
		}
	}
	s := &viteScan{root: root, base: filepath.Base(root)}
	err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			s.unknown("could not read "+s.rel(p), p, 0)
			return nil
		}
		if d.IsDir() {
			if p != top && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !d.Type().IsRegular() {
			if d.Type()&fs.ModeSymlink != 0 && viteConfigName.MatchString(name) && s.inside(p) {
				s.unknown(s.rel(p)+" is a symbolic link", p, 0)
			}
			return nil
		}
		if secretFile(name) || lockfileNames[name] || binaryExts[strings.ToLower(filepath.Ext(name))] {
			return nil
		}
		s.file(p, name)
		return nil
	})
	if err != nil {
		s.unknown("could not read the project", root, 0)
	}
	switch {
	case s.met != nil:
		return s.met
	case s.maybe != nil:
		return s.maybe
	}
	return &exposure{status: models.ConditionNotMet, detail: "no --host on a dev command and no server.host in a vite config, so the dev server listens on localhost only"}
}

type viteScan struct {
	root, base string
	met, maybe *exposure // first of each found, in path order
}

func (s *viteScan) rel(p string) string {
	if r, err := filepath.Rel(s.root, p); err == nil {
		return filepath.ToSlash(r)
	}
	return filepath.Base(p)
}

func escapes(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *viteScan) inside(p string) bool {
	r, err := filepath.Rel(s.root, p)
	return err == nil && !escapes(r)
}

func (s *viteScan) unknown(detail, p string, line int) {
	if s.maybe == nil {
		s.maybe = &exposure{status: models.ConditionUnknown, detail: detail, file: s.rel(p), line: line}
	}
}

func (s *viteScan) exposed(detail, p string, line int) {
	if s.met == nil {
		s.met = &exposure{status: models.ConditionMet, detail: detail, file: s.rel(p), line: line}
	}
}

func (s *viteScan) file(p, name string) {
	inside := s.inside(p)
	isConfig := inside && viteConfigName.MatchString(name)
	info, err := os.Stat(p)
	if err != nil || info.Size() > maxConditionFileBytes {
		if inside {
			s.unknown("could not read "+s.rel(p), p, 0)
		}
		return
	}
	data, err := safefile.Read(p, maxConditionFileBytes)
	if err != nil {
		if inside {
			s.unknown("could not read "+s.rel(p), p, 0)
		}
		return
	}
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return // binary
	}
	text := string(data)
	if isConfig {
		s.config(p, text)
	}

	ancestor := false // the file sits in a directory above the project
	if !inside {
		r, err := filepath.Rel(filepath.Dir(p), s.root)
		ancestor = err == nil && !escapes(r)
	}
	names := inside || namesWord(text, s.base)
	if !inside && !ancestor && !names {
		return // another project's file
	}

	if inside && sourceExts[strings.ToLower(filepath.Ext(name))] && createServer.MatchString(text) && viteImport.MatchString(text) {
		s.unknown(s.rel(p)+" starts vite from code", p, lineOf(text, createServer))
	}
	if !strings.Contains(text, "--") && !strings.Contains(text, "$") {
		return
	}
	launches := launcher.MatchString(text)
	if !launches {
		return
	}
	for i, ln := range commandLines(text) {
		if ln == "" {
			continue
		}
		if viteConfFlag.MatchString(ln) {
			s.unknown("vite runs with a config file chosen on the command line", p, i+1)
		}
		if viteVariable.MatchString(ln) {
			s.unknown("vite runs with arguments from a variable", p, i+1)
		}
		rest := loopbackFlag.ReplaceAllString(ln, " ")
		if !hostFlag.MatchString(rest) {
			continue
		}
		runs := launcher.MatchString(ln)
		switch {
		case !runs && otherServer.MatchString(ln):
			// uvicorn --host and the like
		case runs && previewOnly.MatchString(ln) && !devWord.MatchString(ln):
			// `vite preview` serves a build, not the dev server
		case runs && (inside || ancestor) && names && !otherServer.MatchString(ln) && !previewOnly.MatchString(ln):
			s.exposed("a dev command passes --host", p, i+1)
		default:
			s.unknown("--host appears where it may reach the dev server", p, i+1)
		}
	}
}

// config reads one vite config. Anything but a plain config with no host in
// it, or a literal host, is unknown.
func (s *viteScan) config(p, text string) {
	code := urlLiteral.ReplaceAllString(text, "")
	code = stripComments(code)
	if m := hostLiteral.FindStringIndex(code); m != nil && !strings.Contains(code, "preview") && !strings.Contains(code, "hmr") {
		s.exposed("server.host is set", p, 1+strings.Count(code[:m[0]], "\n"))
		return
	}
	rest := strings.ToLower(hostLocal.ReplaceAllString(code, ""))
	rest = strings.ReplaceAll(rest, "localhost", "")
	switch {
	case strings.Contains(rest, "host"):
		s.unknown("the vite config sets a host depfuse cannot resolve", p, 1+strings.Count(rest[:strings.Index(rest, "host")], "\n"))
	case strings.Contains(code, "..."), strings.Contains(code, "mergeConfig"), relImport.MatchString(code):
		s.unknown("the vite config is assembled from other code", p, 0)
	case len(serverWord.FindAllString(code, -1)) != len(serverLit.FindAllString(code, -1)):
		s.unknown("the vite config does not set server as a plain object", p, 0)
	}
}

// stripComments blanks // and /* */ comments, keeping newlines and strings.
func stripComments(src string) string {
	out := []byte(src)
	var quote byte
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' && quote != '`' {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := bytes.Index(out[i+2:], []byte("*/"))
			stop := len(out)
			if end >= 0 {
				stop = i + 2 + end + 2
			}
			for ; i < stop; i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
			i--
		}
	}
	return string(out)
}

// commandLines splits text into lines, joining a line that ends in a
// backslash with the next. A joined command stays at its first line.
func commandLines(text string) []string {
	lines := strings.Split(text, "\n")
	first := 0
	for i := 1; i < len(lines); i++ {
		head, joined := strings.CutSuffix(strings.TrimRight(lines[first], " \t\r"), "\\")
		if !joined {
			first = i
			continue
		}
		lines[first] = head + " " + lines[i]
		lines[i] = ""
	}
	return lines
}

func lineOf(text string, re *regexp.Regexp) int {
	m := re.FindStringIndex(text)
	if m == nil {
		return 0
	}
	return 1 + strings.Count(text[:m[0]], "\n")
}

func namesWord(text, word string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 || word == "" {
			return false
		}
		i += from
		end := i + len(word)
		before := i == 0 || !isTokenChar(text[i-1]) || text[i-1] == '/' || text[i-1] == '.'
		after := end == len(text) || !isTokenChar(text[end]) || text[end] == '/'
		if before && after {
			return true
		}
		from = i + 1
	}
}
