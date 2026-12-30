package ui

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/rollup"
	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// Compact output caps: the default view is meant to fit one screen.
const (
	compactFixRows      = 10
	compactUpgradeRows  = 5
	compactReviewPkgs   = 4
	compactProjectsRows = 5
)

// RenderScanCompact prints the one-screen scan summary: what to fix first,
// the upgrades that clear the most, and counts for the rest. Everything else
// is behind --full and in the HTML report.
func RenderScanCompact(w io.Writer, result models.ScanResult) {
	fmt.Fprintln(w)
	renderCompactHeader(w, result)
	renderCoverageBanner(w, result.Meta.Coverage)
	if n := len(result.Unresolved); n > 0 {
		fmt.Fprintf(w, "  %s\n", Danger(w, fmt.Sprintf("%d declared package%s could not be pinned to a version and were not checked (--full lists them)", n, plural(n))))
	}
	fmt.Fprintln(w)
	renderCompactVerdicts(w, result)
	renderCompactProjects(w, result)
	if result.Delta != nil && result.Delta.HasChanges() {
		renderDelta(w, result.Delta)
	}
	renderCompactFixNow(w, result)
	renderCompactUpgrades(w, result)
	renderCompactReview(w, result)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", Dim(w, "Every finding with its receipts: --full · one advisory: depfuse cve <id> · full report: HTML (path below)"))
}

func renderCompactHeader(w io.Writer, result models.ScanResult) {
	m := result.Meta
	var parts []string
	if n := len(m.Projects); n > 0 {
		in := strings.Split(m.InputPath, ", ")
		parts = append(parts, Bold(w, fmt.Sprintf("%d input%s · %d projects", len(in), plural(len(in)), n)))
	} else if m.InputPath != "" {
		parts = append(parts, Bold(w, filepath.Base(m.InputPath)))
	}
	pk := thousands(m.ComponentCount) + " packages"
	if dt := m.DependencyTree; dt != nil && dt.Direct > 0 && len(m.Projects) == 0 {
		pk += fmt.Sprintf(" (%d direct)", dt.Direct)
	}
	parts = append(parts, pk)
	if r := m.Role; r != nil {
		parts = append(parts, roleLabel(r.Kind))
	}
	if v := m.SnapshotVersion; v != "" {
		if len(v) >= 10 {
			v = v[:10]
		}
		parts = append(parts, "intel "+v)
	}
	if m.DurationMS >= 1000 {
		parts = append(parts, fmt.Sprintf("%.1f s", float64(m.DurationMS)/1000))
	} else {
		parts = append(parts, fmt.Sprintf("%d ms", m.DurationMS))
	}
	fmt.Fprintf(w, "  %s\n", strings.Join(parts, Dim(w, "  ·  ")))
	var notes []string
	if m.SuppressedCount > 0 {
		notes = append(notes, fmt.Sprintf("%d ignored via .depfuseignore", m.SuppressedCount))
	}
	if m.AcceptedCount > 0 {
		notes = append(notes, fmt.Sprintf("%d accepted risk", m.AcceptedCount))
	}
	if m.ReopenedCount > 0 {
		notes = append(notes, fmt.Sprintf("%d decision%s reopened", m.ReopenedCount, plural(m.ReopenedCount)))
	}
	if len(notes) > 0 {
		fmt.Fprintf(w, "  %s\n", Dim(w, strings.Join(notes, " · ")))
	}
}

func renderCompactVerdicts(w io.Writer, result models.ScanResult) {
	s := result.Summary
	if s.Total == 0 {
		fmt.Fprintf(w, "  %s\n", Bold(w, "No known advisories affect these packages."))
		return
	}
	var sup []string
	if fn := s.Funnel; fn != nil {
		if n := fn.DevOnly - fn.DevOnlyFixNow - fn.DevOnlyReview; n > 0 {
			sup = append(sup, fmt.Sprintf("%d dev-only", n))
		}
		if fn.NotReached > 0 {
			sup = append(sup, fmt.Sprintf("%d not reached", fn.NotReached))
		}
	}
	suppressed := fmt.Sprintf("%d suppressed", s.Suppressed)
	if len(sup) > 0 && s.Suppressed > 0 {
		suppressed += " (" + strings.Join(sup, " · ") + ")"
	}
	fix := fmt.Sprintf("%d FIX NOW", s.FixNow)
	if s.FixNow > 0 {
		fix = Danger(w, fix)
	} else {
		fix = Bold(w, fix)
	}
	fmt.Fprintf(w, "  %s advisories:  %s  ·  %d review  ·  %s\n", thousands(s.Total), fix, s.Review, suppressed)
	switch {
	case s.FixNow == 0:
		fmt.Fprintf(w, "  %s\n", Dim(w, "Nothing is both reachable and weaponized: review the rest on your own schedule."))
	default:
		skip := s.Total - s.FixNow
		fmt.Fprintf(w, "  %s\n", Dim(w, fmt.Sprintf("Fix %d first; %d of %d (%d%%) can wait or are suppressed.", s.FixNow, skip, s.Total, skip*100/s.Total)))
	}
	if fn := s.Funnel; fn != nil && fn.Compromised > 0 {
		fmt.Fprintf(w, "  %s\n", Danger(w, fmt.Sprintf("%d on compromised releases (malicious or sabotaged): remove those before anything else.", fn.Compromised)))
	}
}

// compactPkg is one package version with FIX NOW findings.
type compactPkg struct {
	fixNote                string // describes fix, see fixNote
	project, name, version string
	n                      int
	kev, nuc, msf, edb     bool
	poc, mal, sab          bool
	epss                   float64
	where, fix             string
	rank                   int
}

func renderCompactFixNow(w io.Writer, result models.ScanResult) {
	items := filterFindings(result.Findings, func(f models.Finding) bool {
		return f.Verdict == models.VerdictFixNow || (f.Reopened && f.Verdict != models.VerdictSuppressed)
	})
	if len(items) == 0 {
		return
	}
	by := map[string]*compactPkg{}
	var order []*compactPkg
	for _, f := range items {
		key := f.Project + "\x00" + f.Component.Name + "@" + f.Component.Version
		p := by[key]
		if p == nil {
			p = &compactPkg{project: f.Project, name: f.Component.Name, version: f.Component.Version, rank: int(f.Classification.Priority)}
			by[key] = p
			order = append(order, p)
		}
		p.n++
		sg := f.Classification.Signals
		p.kev, p.nuc, p.msf, p.edb = p.kev || sg.KEV, p.nuc || sg.Nuclei, p.msf || sg.Metasploit, p.edb || sg.ExploitDB
		p.poc, p.mal, p.sab = p.poc || sg.PoCPresent, p.mal || sg.Malicious, p.sab || sg.Sabotage
		if sg.EPSS > p.epss {
			p.epss = sg.EPSS
		}
		if r := int(f.Classification.Priority); r < p.rank {
			p.rank = r
		}
		if w := compactWhere(f); p.where == "" || whereRank(w) < whereRank(p.where) {
			p.where = w
		}
		if fix := maxFix(p.fix, f); fix != p.fix {
			p.fix, p.fixNote = fix, fixNote(f.Remediation.Breaking, f.Remediation.FixAdvisories)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.mal != b.mal {
			return a.mal
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.n != b.n {
			return a.n > b.n
		}
		return a.name < b.name
	})
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s  %s\n", Danger(w, "FIX NOW"), Dim(w, fmt.Sprintf("%d advisor%s in %d package%s", len(items), pluralY(len(items)), len(order), plural(len(order)))))
	shown := order
	if len(shown) > compactFixRows {
		shown = shown[:compactFixRows]
	}
	multi := len(result.Meta.Projects) > 0
	rows := make([][]string, 0, len(shown))
	for _, p := range shown {
		pkg := p.name + "@" + p.version
		if multi {
			pkg = Dim(w, truncateMiddle(p.project, 36)+"  ") + pkg
		}
		rows = append(rows, []string{pkg, fmt.Sprintf("%d", p.n), p.signals(w), Dim(w, p.where), p.fixText()})
	}
	printColumns(w, rows, []int{0, 0, 0, 40, 0})
	if more := len(order) - len(shown); more > 0 {
		fmt.Fprintf(w, "    %s\n", Dim(w, fmt.Sprintf("+%d more package%s: --full", more, plural(more))))
	}
}

func (p *compactPkg) signals(w io.Writer) string {
	var parts []string
	switch {
	case p.sab:
		parts = append(parts, badge(w, "SAB", red))
	case p.mal:
		parts = append(parts, badge(w, "MAL", red))
	}
	if p.kev {
		parts = append(parts, badge(w, "KEV", red))
	}
	if p.nuc {
		parts = append(parts, badge(w, "Nuc", orange))
	}
	if p.msf {
		parts = append(parts, badge(w, "MSF", yellow))
	}
	if p.edb {
		parts = append(parts, badge(w, "EDB", yellow))
	}
	if p.poc {
		parts = append(parts, badge(w, "PoC", cyan))
	}
	if p.epss >= 0.10 {
		parts = append(parts, fmt.Sprintf("EPSS %.2f", p.epss))
	}
	return strings.Join(parts, " ")
}

func (p *compactPkg) fixText() string {
	switch {
	case p.mal && p.fix != "":
		return "remove · pin ≥ " + p.fix + p.fixNote
	case p.mal:
		return "remove this version"
	case p.fix != "":
		return "→ ≥ " + p.fix + p.fixNote
	default:
		return "no fix yet"
	}
}

// compactWhere says in a few words why a FIX NOW finding is in play.
func compactWhere(f models.Finding) string {
	if f.Classification.Signals.Malicious {
		return "compromised release"
	}
	r := f.Reachability
	switch {
	case r == nil:
		return "not analyzed"
	case r.Condition != nil && r.Condition.Status == models.ConditionMet && r.Condition.Where() != "":
		return "condition met, " + r.Condition.Where()
	case r.Status == models.ReachNotInProduction:
		return "dev-only, runs on dev/CI"
	case r.NotLoaded():
		return "declared, never loaded"
	}
	// The last app-code step is the call into the package, not the import.
	for _, p := range r.CallPaths {
		var at *models.CallStep
		for i := range p.Steps {
			if p.Steps[i].File != "" {
				at = &p.Steps[i]
			}
		}
		if at != nil {
			if at.Line > 0 {
				return fmt.Sprintf("%s:%d", at.File, at.Line)
			}
			return at.File
		}
	}
	if !f.Component.Direct && len(f.Component.Path) > 1 {
		return "via " + f.Component.Path[0] + ", not ruled out"
	}
	return "not ruled out"
}

// whereRank prefers a traced call site over weaker reasons.
func whereRank(s string) int {
	switch {
	case s == "compromised release":
		return 0
	case strings.Contains(s, "not ruled out"), s == "not analyzed":
		return 3
	case strings.HasPrefix(s, "dev-only"), strings.HasPrefix(s, "declared"):
		return 2
	default:
		return 1
	}
}

// maxFix keeps the highest fix version, the one that clears every finding.
func maxFix(cur string, f models.Finding) string {
	if f.Remediation == nil || f.Remediation.FixVersion == "" {
		return cur
	}
	v := f.Remediation.FixVersion
	if cur == "" || semver.CompareStr(v, cur) > 0 {
		return v
	}
	return cur
}

func renderCompactUpgrades(w io.Writer, result models.ScanResult) {
	open := filterFindings(result.Findings, func(f models.Finding) bool { return f.Verdict != models.VerdictSuppressed })
	// Compromised releases are already in FIX NOW with "remove".
	var rollups []rollup.UpgradeRollup
	for _, ru := range rollup.BuildUpgradeRollup(result.Components, open) {
		if !ru.Compromised {
			rollups = append(rollups, ru)
		}
	}
	if len(rollups) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s  %s\n", Bold(w, "Upgrades"), Dim(w, "that clear the most open advisories"))
	shown := rollups
	if len(shown) > compactUpgradeRows {
		shown = shown[:compactUpgradeRows]
	}
	rows := make([][]string, 0, len(shown))
	for _, r := range shown {
		root := r.RootName
		if r.RootVersion != "" {
			root += "@" + r.RootVersion
		}
		if r.Project != "" {
			root = Dim(w, truncateMiddle(r.Project, 36)+"  ") + root
		}
		fix := rollupFixText(r)
		if len(r.Transitive) > 0 && len(r.Transitive) < r.PackageCount {
			fix += Dim(w, fmt.Sprintf("  (+%d in its dependencies)", len(r.Transitive)))
		} else if len(r.Transitive) > 0 {
			names := make([]string, 0, 2)
			for i, t := range r.Transitive {
				if i == 2 {
					break
				}
				names = append(names, t.Name)
			}
			fix = "fixes in " + strings.Join(names, ", ")
			if n := len(r.Transitive) - len(names); n > 0 {
				fix += fmt.Sprintf(" +%d", n)
			}
			fix = Dim(w, fix+": newer "+r.RootName+" or an override")
		}
		rows = append(rows, []string{formatLevel(w, r.Worst), root, fmt.Sprintf("%d", r.FindingCount), fix})
	}
	printColumns(w, rows, nil)
	if more := len(rollups) - len(shown); more > 0 {
		fmt.Fprintf(w, "    %s\n", Dim(w, fmt.Sprintf("+%d more upgrade%s: --full", more, plural(more))))
	}
}

func renderCompactReview(w io.Writer, result models.ScanResult) {
	review := filterFindings(result.Findings, func(f models.Finding) bool {
		return f.Verdict == models.VerdictReview && !f.Reopened
	})
	if len(review) == 0 {
		return
	}
	type pc struct {
		name string
		n    int
	}
	counts := map[string]int{}
	direct := 0
	for _, f := range review {
		counts[f.Component.Name+"@"+f.Component.Version]++
		if f.Component.Direct {
			direct++
		}
	}
	list := make([]pc, 0, len(counts))
	for k, n := range counts {
		list = append(list, pc{k, n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].name < list[j].name
	})
	fmt.Fprintln(w)
	noEvidence := ", no exploit evidence"
	if len(filterFindings(review, conditionHeld)) > 0 {
		noEvidence = "" // the line below accounts for the ones that have it
	}
	fmt.Fprintf(w, "  %s  %s\n", Bold(w, "REVIEW"), Dim(w, fmt.Sprintf("%d advisor%s: reachable or not ruled out%s (%d direct · %d transitive)", len(review), pluralY(len(review)), noEvidence, direct, len(review)-direct)))
	parts := make([]string, 0, compactReviewPkgs+1)
	for i, p := range list {
		if i == compactReviewPkgs {
			parts = append(parts, fmt.Sprintf("+%d more package%s", len(list)-i, plural(len(list)-i)))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %s", p.name, Dim(w, fmt.Sprintf("(%d)", p.n))))
	}
	fmt.Fprintf(w, "    %s\n", strings.Join(parts, Dim(w, " · ")))
	if held := filterFindings(review, conditionHeld); len(held) > 0 {
		names := map[string]bool{}
		var pkgs []string
		for _, f := range held {
			if !names[f.Component.Name] {
				names[f.Component.Name] = true
				pkgs = append(pkgs, f.Component.Name)
			}
		}
		fmt.Fprintf(w, "    %s\n", Dim(w, fmt.Sprintf("%d of these ha%s exploit evidence, but the project does not meet the condition the advisory states (%s); --full shows why", len(held), map[bool]string{true: "s", false: "ve"}[len(held) == 1], strings.Join(pkgs, ", "))))
	}
}

func renderCompactProjects(w io.Writer, result models.ScanResult) {
	ps := append([]models.ProjectSummary(nil), result.Meta.Projects...)
	if len(ps) == 0 {
		return
	}
	withFix, withReview, clean, failed := 0, 0, 0, 0
	for _, p := range ps {
		switch {
		case p.Error != "":
			failed++
		case p.Summary.FixNow > 0:
			withFix++
		case p.Summary.Review > 0:
			withReview++
		default:
			clean++
		}
	}
	parts := []string{fmt.Sprintf("%d with FIX NOW", withFix), fmt.Sprintf("%d with review only", withReview), fmt.Sprintf("%d clear", clean)}
	if failed > 0 {
		parts = append(parts, Danger(w, fmt.Sprintf("%d not scanned", failed)))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s  %s\n", Bold(w, fmt.Sprintf("%d projects", len(ps))), Dim(w, strings.Join(parts, " · ")))
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i].Summary, ps[j].Summary
		if (ps[i].Error != "") != (ps[j].Error != "") {
			return ps[i].Error != ""
		}
		if a.FixNow != b.FixNow {
			return a.FixNow > b.FixNow
		}
		return a.Review > b.Review
	})
	var rows [][]string
	for _, p := range ps {
		if len(rows) == compactProjectsRows || (p.Error == "" && p.Summary.FixNow+p.Summary.Review == 0) {
			break
		}
		if p.Error != "" {
			rows = append(rows, []string{truncateMiddle(p.Label, 48), Danger(w, "not scanned: "+truncateOneLine(p.Error, 40)), ""})
			continue
		}
		fix := fmt.Sprintf("%d fix now", p.Summary.FixNow)
		if p.Summary.FixNow > 0 {
			fix = Danger(w, fix)
		} else {
			fix = Dim(w, fix)
		}
		rows = append(rows, []string{truncateMiddle(p.Label, 48), fix, fmt.Sprintf("%d review", p.Summary.Review)})
	}
	printColumns(w, rows, nil)
}

// printColumns prints rows as space-aligned columns (ANSI-aware), indented
// under a heading. maxWidth caps a column's width; 0 means no cap.
func printColumns(w io.Writer, rows [][]string, maxWidth []int) {
	if len(rows) == 0 {
		return
	}
	cols := 0
	for _, r := range rows {
		cols = max(cols, len(r))
	}
	widths := make([]int, cols)
	for _, r := range rows {
		for i, c := range r {
			if i < len(maxWidth) && maxWidth[i] > 0 && displayWidth(c) > maxWidth[i] {
				r[i] = truncateVisible(c, maxWidth[i])
				c = r[i]
			}
			widths[i] = max(widths[i], displayWidth(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		b.WriteString("    ")
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-displayWidth(c)+2))
			}
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
}

// truncateVisible shortens plain or styled text to width, dropping styling
// when it has to cut.
func truncateVisible(s string, width int) string {
	plain := stripANSI(s)
	if displayWidth(plain) <= width {
		return s
	}
	return truncateOneLine(plain, width)
}

// truncateMiddle keeps the start and end of a long label.
func truncateMiddle(s string, width int) string {
	r := []rune(s)
	if len(r) <= width || width < 5 {
		return s
	}
	head := (width - 1) / 2
	tail := width - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// thousands formats n with comma separators.
func thousands(n int) string {
	s := fmt.Sprintf("%d", n)
	if n < 0 || len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}
