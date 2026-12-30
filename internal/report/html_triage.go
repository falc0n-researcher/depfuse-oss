package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// triageMinutesPerAlert is the stated assumption behind the report's
// "time to first fix" framing: how long reading and deciding on one
// dependency alert takes by hand. It is printed next to every figure that
// uses it.
const triageMinutesPerAlert = 30

// triageView is everything the triage report renders, computed once.
type triageView struct {
	Result     models.ScanResult
	Project    string
	Funnel     models.Funnel
	FixNow     []models.Finding
	Reachable  []models.Finding // REVIEW, reachable with call paths
	Unresolved []models.Finding // REVIEW, potentially reachable
	Suppressed []models.Finding
	Other      []models.Finding // advisory-only verdicts (package/cve paths)
	NoReach    bool             // reachability did not run
}

func buildTriageView(result models.ScanResult) triageView {
	v := triageView{Result: result, Project: projectLabel(result.Meta)}
	if result.Summary.Funnel != nil {
		v.Funnel = *result.Summary.Funnel
	} else if f := ComputeFunnel(result.Findings); f != nil {
		v.Funnel = *f
	}
	v.NoReach = result.Meta.Reachability == nil
	for _, f := range result.Findings {
		switch f.Verdict {
		case models.VerdictFixNow:
			v.FixNow = append(v.FixNow, f)
		case models.VerdictReview:
			if f.Reachability != nil && f.Reachability.Status == models.ReachReachable {
				v.Reachable = append(v.Reachable, f)
			} else {
				v.Unresolved = append(v.Unresolved, f)
			}
		case models.VerdictSuppressed:
			v.Suppressed = append(v.Suppressed, f)
		default:
			v.Other = append(v.Other, f)
		}
	}
	// Within REVIEW, the strongest exploit signal first; findings arrive
	// ranked, so a stable sort keeps the remaining order deterministic.
	byEPSS := func(list []models.Finding) {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].Classification.Signals.EPSS > list[j].Classification.Signals.EPSS
		})
	}
	byEPSS(v.Reachable)
	byEPSS(v.Unresolved)
	return v
}

func projectLabel(meta models.ScanMeta) string {
	if n := len(meta.Projects); n > 0 {
		return fmt.Sprintf("%d projects", n)
	}
	if p := meta.Project; p != nil && p.Name != "" {
		if p.Version != "" {
			return p.Name + "@" + p.Version
		}
		return p.Name
	}
	if meta.ResolvedPackage != "" {
		return meta.ResolvedPackage
	}
	if meta.InputPath != "" {
		return filepath.Base(filepath.Clean(meta.InputPath))
	}
	return "scan"
}

func buildTriagePage(result models.ScanResult) string {
	v := buildTriageView(result)
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	b.WriteString(`<meta name="viewport" content="width=device-width, initial-scale=1">` + "\n")
	b.WriteString(`<meta name="generator" content="depfuse">` + "\n")
	fmt.Fprintf(&b, "<title>%s · depfuse triage</title>\n", esc(v.Project))
	b.WriteString(triageStyles)
	b.WriteString("</head><body><main class=\"page\">\n")

	writeTriageHeader(&b, v)
	if v.advisoryOnly() {
		writeAdvisoryHero(&b, v)
	} else {
		writeFunnelHero(&b, v)
		writeTriageMath(&b, v)
	}
	writeProjectsSection(&b, v)
	writeFixNowSection(&b, v)
	writeReviewSection(&b, v)
	writeSuppressedSection(&b, v)
	writeOtherSection(&b, v)
	writeMethodSection(&b, v)

	b.WriteString("</main></body></html>\n")
	return b.String()
}

// ── Header ──────────────────────────────────────────────────────────────

func writeTriageHeader(b *strings.Builder, v triageView) {
	meta := v.Result.Meta
	b.WriteString(`<header class="top">`)
	b.WriteString(`<div class="brand"><span class="mark" aria-hidden="true">▲</span>depfuse <span class="dim">· triage report</span></div>`)
	fmt.Fprintf(b, `<h1>%s</h1>`, esc(v.Project))
	b.WriteString(`<div class="meta">`)
	metaItem(b, "scanned", meta.Timestamp.UTC().Format("2006-01-02 15:04 UTC"))
	metaItem(b, "packages", fmt.Sprint(meta.ComponentCount))
	if meta.SnapshotVersion != "" {
		metaItem(b, "intel", meta.SnapshotVersion)
	}
	if r := meta.Reachability; r != nil {
		metaItem(b, "files parsed", fmt.Sprint(r.FilesParsed))
		if r.SymbolsVersion != "" {
			metaItem(b, "symbols", r.SymbolsVersion)
		}
	}
	b.WriteString(`</div></header>`)
	if v.NoReach && !v.advisoryOnly() {
		b.WriteString(`<p class="banner">Reachability did not run for this scan, so nothing is suppressed: every finding counts as potentially reachable. Run <code>depfuse scan</code> on the project directory to trace calls.</p>`)
	}
}

func metaItem(b *strings.Builder, label, value string) {
	fmt.Fprintf(b, `<span><i>%s</i> %s</span>`, esc(label), esc(value))
}

// advisoryOnly reports a result with no project verdicts at all, such as a
// `depfuse cve` lookup: there is no app to trace, so the funnel and triage
// math do not apply.
func (v triageView) advisoryOnly() bool {
	return len(v.Other) > 0 && len(v.FixNow)+len(v.Reachable)+len(v.Unresolved)+len(v.Suppressed) == 0
}

func writeAdvisoryHero(b *strings.Builder, v triageView) {
	counts := map[models.Verdict]int{}
	for _, f := range v.Other {
		counts[f.Verdict]++
	}
	b.WriteString(`<section class="hero" aria-label="Advisory verdicts">`)
	noun := "advisories"
	if len(v.Other) == 1 {
		noun = "advisory"
	}
	fmt.Fprintf(b, `<p class="headline">%d %s · no project to trace, so verdicts rest on exploit evidence alone.</p>`, len(v.Other), noun)
	b.WriteString(`<div class="queues">`)
	queue(b, "q-hot", counts[models.VerdictPatchNow], "patch now", "actively exploited or weaponized")
	queue(b, "q-warn", counts[models.VerdictPatchSoon], "patch soon", "exploit evidence, not in KEV")
	queue(b, "q-ok", counts[models.VerdictWatch], "watch", "no exploit evidence yet")
	b.WriteString(`</div><p class="legend">Run <code>depfuse scan</code> on a project to see which of these its code reaches.</p></section>`)
}

// ── 5.1 The funnel ──────────────────────────────────────────────────────

func writeFunnelHero(b *strings.Builder, v triageView) {
	fn := v.Funnel
	b.WriteString(`<section class="hero" aria-label="Triage funnel">`)
	if fn.Flagged == 0 {
		b.WriteString(`<p class="headline">No known vulnerabilities in the resolved dependencies.</p></section>`)
		return
	}

	deprior := fn.Flagged - fn.FixNow
	fmt.Fprintf(b, `<p class="headline">You can deprioritize <b>%d of %d</b> alerts (%s).`,
		deprior, fn.Flagged, pct(deprior, fn.Flagged))
	switch fn.FixNow {
	case 0:
		b.WriteString(` None are both reachable and weaponized.</p>`)
	case 1:
		b.WriteString(` Here is the <b class="hot">1</b> that matters, and why.</p>`)
	default:
		fmt.Fprintf(b, ` Here are the <b class="hot">%d</b> that matter, and why.</p>`, fn.FixNow)
	}

	b.WriteString(`<div class="funnel">`)
	// Stage 1: everything flagged.
	funnelStage(b, "flagged", fn.Flagged, "dependency CVEs flagged", "", []funnelSeg{
		{fn.Flagged, "seg-all", ""},
	}, fn.Flagged)
	// Stage 2: reachability split.
	inCode := fn.Reachable + fn.PotentiallyReachable
	note := fmt.Sprintf("%d traced to a call site · %d not ruled out", fn.Reachable, fn.PotentiallyReachable)
	if fn.NotReached > 0 {
		note += fmt.Sprintf(" · %d not reached (suppressed)", fn.NotReached)
	}
	if fn.DevOnly > 0 {
		note += fmt.Sprintf(" · %d development dependencies only", fn.DevOnly)
	}
	funnelStage(b, "reach", inCode, "reachable or not ruled out", note, []funnelSeg{
		{fn.Reachable, "seg-reach", "reachable"},
		{fn.PotentiallyReachable, "seg-maybe", "not ruled out"},
		{fn.NotReached, "seg-off", "not reached"},
		{fn.DevOnly, "seg-off", "development only"},
	}, fn.Flagged)
	// Stage 3: weaponized.
	fixNote := "fix these first"
	if fn.Compromised > 0 {
		fixNote = fmt.Sprintf("%d compromised version%s (malicious or sabotaged): remove first", fn.Compromised, plural(fn.Compromised))
	}
	funnelStage(b, "fix", fn.FixNow, "reachable or not ruled out, and weaponized", fixNote, []funnelSeg{
		{fn.FixNow, "seg-hot", "fix now"},
	}, fn.Flagged)
	b.WriteString(`</div>`)

	b.WriteString(`<p class="legend">Weaponized = in KEV, a Metasploit / Nuclei / Exploit-DB module, a public PoC, or EPSS ≥ `)
	b.WriteString(esc(epssThreshold(v.Result.Meta)))
	b.WriteString(`. “Not ruled out” means the analysis could not prove the code unreachable; it is never suppressed.</p>`)
	b.WriteString(`</section>`)
}

type funnelSeg struct {
	N     int
	Class string
	Label string
}

func funnelStage(b *strings.Builder, key string, n int, label, note string, segs []funnelSeg, total int) {
	fmt.Fprintf(b, `<div class="stage stage-%s"><div class="count">%d</div><div class="body">`, key, n)
	fmt.Fprintf(b, `<div class="label">%s</div><div class="bar" role="img" aria-label="%s">`, esc(label), esc(fmt.Sprintf("%d of %d", n, total)))
	for _, s := range segs {
		if s.N == 0 {
			continue
		}
		w := 100 * float64(s.N) / float64(max(total, 1))
		if w < 0.8 {
			w = 0.8 // keep a single finding visible
		}
		title := fmt.Sprintf("%d", s.N)
		if s.Label != "" {
			title += " " + s.Label
		}
		fmt.Fprintf(b, `<span class="%s" style="width:%.2f%%" title="%s"></span>`, s.Class, w, esc(title))
	}
	b.WriteString(`</div>`)
	if note != "" {
		fmt.Fprintf(b, `<div class="note">%s</div>`, esc(note))
	}
	b.WriteString(`</div></div>`)
}

func epssThreshold(meta models.ScanMeta) string {
	if meta.VerdictPolicy != nil && meta.VerdictPolicy.EPSSThreshold > 0 {
		return fmt.Sprintf("%.2f", meta.VerdictPolicy.EPSSThreshold)
	}
	return "0.10"
}

func pct(n, total int) string {
	if total == 0 {
		return "0%"
	}
	p := 100 * float64(n) / float64(total)
	if p > 99 && n < total {
		return fmt.Sprintf("%.1f%%", p)
	}
	return fmt.Sprintf("%.0f%%", p)
}

// ── 5.3 The triage math ─────────────────────────────────────────────────

func writeTriageMath(b *strings.Builder, v triageView) {
	fn := v.Funnel
	if fn.Flagged == 0 {
		return
	}
	review := len(v.Reachable) + len(v.Unresolved)
	b.WriteString(`<section class="math"><h2>Triage math</h2><div class="queues">`)
	hot := "reachable or not ruled out, and weaponized"
	if fn.DevOnlyFixNow > 0 {
		hot = "reachable, not ruled out or dev-only, and weaponized"
	}
	queue(b, "q-hot", fn.FixNow, "act now", hot)
	queue(b, "q-warn", review, "review later", fmt.Sprintf("%d with a traced call · %d not ruled out", len(v.Reachable), len(v.Unresolved)))
	queue(b, "q-ok", len(v.Suppressed), "skip", skipNote(fn))
	b.WriteString(`</div>`)

	before := hours(fn.Flagged)
	after := hours(fn.FixNow)
	fmt.Fprintf(b, `<p class="sum">Before the first fix: read <b>%d</b> alert%s instead of <b>%d</b> — about <b>%s</b> instead of <b>%s</b> at %d minutes per alert (an assumption, not a measurement).`,
		fn.FixNow, plural(fn.FixNow), fn.Flagged, after, before, triageMinutesPerAlert)
	if n := len(v.Suppressed); n > 0 {
		verb := "leave"
		if n == 1 {
			verb = "leaves"
		}
		fmt.Fprintf(b, ` %d alert%s %s the queue for good: scanners that read OpenVEX honor the not_affected call.`, n, plural(n), verb)
	}
	b.WriteString(`</p></section>`)
}

func queue(b *strings.Builder, class string, n int, label, note string) {
	fmt.Fprintf(b, `<div class="queue %s"><div class="n">%d</div><div class="ql">%s</div><div class="qn">%s</div></div>`, class, n, esc(label), esc(note))
}

func hours(alerts int) string {
	m := alerts * triageMinutesPerAlert
	if m < 60 {
		return fmt.Sprintf("%d min", m)
	}
	h := float64(m) / 60
	if h == float64(int(h)) {
		return fmt.Sprintf("%d h", int(h))
	}
	return fmt.Sprintf("%.1f h", h)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ── 5.2 FIX NOW: call-path evidence ─────────────────────────────────────

func writeFixNowSection(b *strings.Builder, v triageView) {
	if len(v.FixNow) == 0 {
		return
	}
	fmt.Fprintf(b, `<section class="fixnow"><h2><span class="pill pill-hot">FIX NOW</span> %d finding%s · reachable or not ruled out, and weaponized</h2>`, len(v.FixNow), plural(len(v.FixNow)))
	for _, f := range v.FixNow {
		writeFindingCard(b, f)
	}
	b.WriteString(`</section>`)
}

func writeFindingCard(b *strings.Builder, f models.Finding) {
	c := f.CveMatch
	b.WriteString(`<article class="card">`)
	b.WriteString(`<header>`)
	fmt.Fprintf(b, `<div class="pkg">%s<span class="ver">@%s</span></div>`, esc(f.Component.Name), esc(f.Component.Version))
	if f.Project != "" {
		fmt.Fprintf(b, `<div class="sub">in %s</div>`, esc(f.Project))
	}
	fmt.Fprintf(b, `<a class="cve" href="%s">%s</a>`, esc(cvePrimaryURL(c)), esc(advisoryID(f)))
	if t := strings.TrimSpace(c.Summary); t != "" {
		fmt.Fprintf(b, `<div class="title">%s</div>`, esc(t))
	}
	b.WriteString(`</header>`)

	b.WriteString(`<dl>`)
	b.WriteString(`<dt>reachability</dt><dd>`)
	writeReachLine(b, f.Reachability)
	b.WriteString(`</dd>`)
	b.WriteString(`<dt>exploit</dt><dd>`)
	writeEvidenceChips(b, f)
	b.WriteString(`</dd>`)
	if via := installedVia(f.Component); via != "" {
		fmt.Fprintf(b, `<dt>installed</dt><dd>%s</dd>`, esc(via))
	}
	if r := f.Remediation; r != nil {
		fmt.Fprintf(b, `<dt>fix</dt><dd>%s</dd>`, esc(fixLine(*r)))
	}
	b.WriteString(`</dl>`)

	if r := f.Reachability; r != nil && len(r.CallPaths) > 0 {
		writeCallPaths(b, f)
	}
	if f.VerdictReason != "" {
		fmt.Fprintf(b, `<p class="why">%s</p>`, esc(f.VerdictReason))
	}
	b.WriteString(`</article>`)
}

// conditionLine states the advisory's condition and what the project shows.
func conditionLine(c *models.AdvisoryCondition) string {
	if c == nil {
		return ""
	}
	state := map[models.ConditionStatus]string{
		models.ConditionMet:     "The project meets the advisory's condition",
		models.ConditionNotMet:  "The project does not meet the advisory's condition",
		models.ConditionUnknown: "The advisory's condition is not ruled out",
	}[c.Status]
	line := fmt.Sprintf("%s — %s: %s", state, c.Text, c.Detail)
	if w := c.Where(); w != "" {
		line += " (" + w + ")"
	}
	return line
}

func writeReachLine(b *strings.Builder, r *models.Reachability) {
	if r == nil {
		b.WriteString(`<span class="pill pill-maybe">NOT CHECKED</span> reachability did not run; treated as reachable`)
		return
	}
	switch r.Status {
	case models.ReachReachable:
		b.WriteString(`<span class="pill pill-reach">REACHABLE</span> `)
	case models.ReachNotReached:
		b.WriteString(`<span class="pill pill-ok">NOT REACHED</span> `)
	case models.ReachNotInProduction:
		b.WriteString(`<span class="pill pill-ok">DEV ONLY</span> `)
	default:
		b.WriteString(`<span class="pill pill-maybe">NOT RULED OUT</span> `)
	}
	b.WriteString(esc(r.Reason))
	if c := conditionLine(r.Condition); c != "" {
		fmt.Fprintf(b, `<span class="unk">%s</span>`, esc(c))
	}
	if len(r.Unknowns) > 0 {
		fmt.Fprintf(b, `<span class="unk">%s</span>`, esc(strings.Join(r.Unknowns, " · ")))
	}
}

// writeCallPaths draws each chain from app code to the vulnerable symbol.
// The first path is open; the rest sit behind one disclosure.
func writeCallPaths(b *strings.Builder, f models.Finding) {
	paths := f.Reachability.CallPaths
	b.WriteString(`<div class="paths">`)
	writeCallPath(b, paths[0])
	if len(paths) > 1 {
		fmt.Fprintf(b, `<details><summary>+%d more call site%s</summary>`, len(paths)-1, plural(len(paths)-1))
		for _, p := range paths[1:] {
			writeCallPath(b, p)
		}
		b.WriteString(`</details>`)
	}
	b.WriteString(`</div>`)
}

func writeCallPath(b *strings.Builder, p models.CallPath) {
	site, hasSite := p.CallSite()
	b.WriteString(`<ol class="path">`)
	for _, st := range p.Steps {
		class := "step"
		switch {
		case st.File == "":
			class += " sink"
		case hasSite && st == site:
			class += " site"
		}
		fmt.Fprintf(b, `<li class="%s">`, class)
		if st.File != "" {
			loc := st.File
			if st.Line > 0 {
				loc = fmt.Sprintf("%s:%d", st.File, st.Line)
			}
			fmt.Fprintf(b, `<span class="loc">%s</span>`, esc(loc))
			if st.Code != "" {
				fmt.Fprintf(b, `<code>%s</code>`, esc(trimCode(st.Code)))
			} else {
				fmt.Fprintf(b, `<code>%s</code>`, esc(st.Symbol))
			}
		} else {
			fmt.Fprintf(b, `<span class="loc">%s</span><span class="tag">vulnerable</span>`, esc(strings.TrimSuffix(st.Symbol, " (vulnerable)")))
		}
		b.WriteString(`</li>`)
	}
	b.WriteString(`</ol>`)
}

func trimCode(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 110 {
		return string(r[:109]) + "…"
	}
	return s
}

func writeEvidenceChips(b *strings.Builder, f models.Finding) {
	s := f.Classification.Signals
	urls := signalURLMap(f)
	chip := func(on bool, label, key, class string) {
		if !on {
			return
		}
		if u := urls[key]; u != "" {
			fmt.Fprintf(b, `<a class="chip %s" href="%s">%s</a>`, class, esc(u), esc(label))
			return
		}
		fmt.Fprintf(b, `<span class="chip %s">%s</span>`, class, esc(label))
	}
	chip(s.Sabotage, "sabotaged release", "mal", "chip-hot")
	chip(s.Malicious && !s.Sabotage, "malicious version", "mal", "chip-hot")
	chip(s.KEV, "KEV", "kev", "chip-hot")
	chip(s.Metasploit, "Metasploit", "msf", "chip-hot")
	chip(s.Nuclei, "Nuclei", "nuclei", "chip-warn")
	chip(s.ExploitDB, "Exploit-DB", "edb", "chip-warn")
	switch {
	case s.PoCVerified:
		chip(true, "PoC verified", "poc", "chip-warn")
	case s.PoCPresent:
		chip(true, "public PoC", "poc", "chip-warn")
	}
	if s.EPSS > 0 {
		class := "chip-dim"
		if s.EPSS >= 0.10 {
			class = "chip-warn"
		}
		fmt.Fprintf(b, `<span class="chip %s">EPSS %.2f</span>`, class, s.EPSS)
	}
	if !s.Malicious && !s.KEV && !s.Metasploit && !s.Nuclei && !s.ExploitDB && !s.PoCPresent && !s.PoCVerified && s.EPSS <= 0 {
		b.WriteString(`<span class="chip chip-dim">no exploit signal</span>`)
	}
}

// installedVia says how the vulnerable copy got into node_modules.
func installedVia(c models.Component) string {
	scope := "prod"
	if c.Scope == models.ScopeDev {
		scope = "dev"
	}
	switch {
	case c.Direct:
		return "direct " + scope + " dependency"
	case len(c.Dependents) > 0:
		return "transitive " + scope + " dependency, loaded by " + strings.Join(c.Dependents, ", ")
	case len(c.Path) > 1:
		return "transitive " + scope + " dependency via " + strings.Join(c.Path[:len(c.Path)-1], " → ")
	default:
		return "transitive " + scope + " dependency"
	}
}

func fixLine(r models.Remediation) string {
	if !r.FixAvailable || r.FixVersion == "" {
		return r.Label()
	}
	s := "upgrade to " + r.FixVersion
	if r.Jump != "" {
		s += " (" + string(r.Jump)
		if r.Breaking {
			s += ", breaking"
		}
		s += ")"
	}
	if note := r.FixNote(); note != "" {
		s += "; " + note
	}
	return s
}

// ── REVIEW ──────────────────────────────────────────────────────────────

func writeReviewSection(b *strings.Builder, v triageView) {
	n := len(v.Reachable) + len(v.Unresolved)
	if n == 0 {
		return
	}
	note := "no exploit signal yet"
	if c := v.Funnel.ConditionNotMet; c > 0 {
		note = fmt.Sprintf("%d with exploit evidence, but the project does not meet the advisory's condition; no exploit signal for the rest", c)
	}
	fmt.Fprintf(b, `<section class="review"><h2><span class="pill pill-warn">REVIEW</span> %d finding%s · %s</h2>`, n, plural(n), esc(note))
	if len(v.Reachable) > 0 {
		fmt.Fprintf(b, `<h3>Traced to a call site <span class="dim">(%d)</span></h3>`, len(v.Reachable))
		writeFindingTable(b, v.Reachable, true)
	}
	if len(v.Unresolved) > 0 {
		fmt.Fprintf(b, `<details class="fold"><summary><h3>Not ruled out <span class="dim">(%d)</span></h3><span class="dim">No curated symbol data, or a call the analysis could not resolve. Never suppressed.</span></summary>`, len(v.Unresolved))
		writeFindingTable(b, v.Unresolved, false)
		b.WriteString(`</details>`)
	}
	b.WriteString(`</section>`)
}

func writeFindingTable(b *strings.Builder, list []models.Finding, withPaths bool) {
	b.WriteString(`<table><thead><tr><th>package</th><th>advisory</th><th>evidence</th><th>fix</th></tr></thead><tbody>`)
	for _, f := range list {
		b.WriteString(`<tr><td class="pkgcell">`)
		fmt.Fprintf(b, `%s<span class="ver">@%s</span>`, esc(f.Component.Name), esc(f.Component.Version))
		if !f.Component.Direct {
			b.WriteString(` <span class="dim">transitive</span>`)
		}
		if f.Project != "" {
			fmt.Fprintf(b, `<div class="sub">%s</div>`, esc(f.Project))
		}
		b.WriteString(`</td><td>`)
		fmt.Fprintf(b, `<a href="%s">%s</a>`, esc(cvePrimaryURL(f.CveMatch)), esc(advisoryID(f)))
		if t := strings.TrimSpace(f.CveMatch.Summary); t != "" {
			fmt.Fprintf(b, `<div class="sub">%s</div>`, esc(t))
		}
		if f.Reachability != nil && f.Verdict == models.VerdictReview {
			if c := conditionLine(f.Reachability.Condition); c != "" {
				fmt.Fprintf(b, `<div class="sub">%s</div>`, esc(c))
			}
		}
		if withPaths && f.Reachability != nil && len(f.Reachability.CallPaths) > 0 {
			fmt.Fprintf(b, `<details class="inline"><summary>%s</summary>`, esc(siteSummary(f.Reachability)))
			for _, p := range f.Reachability.CallPaths {
				writeCallPath(b, p)
			}
			b.WriteString(`</details>`)
		}
		b.WriteString(`</td><td>`)
		writeEvidenceChips(b, f)
		b.WriteString(`</td><td>`)
		if f.Remediation != nil {
			b.WriteString(esc(fixLine(*f.Remediation)))
		}
		b.WriteString(`</td></tr>`)
	}
	b.WriteString(`</tbody></table>`)
}

func siteSummary(r *models.Reachability) string {
	st, ok := r.CallPaths[0].CallSite()
	if !ok {
		return "call path"
	}
	s := fmt.Sprintf("%s:%d", st.File, st.Line)
	if n := len(r.CallPaths) - 1; n > 0 {
		s += fmt.Sprintf(" (+%d more)", n)
	}
	return s
}

// ── SUPPRESSED ──────────────────────────────────────────────────────────

func writeSuppressedSection(b *strings.Builder, v triageView) {
	if len(v.Suppressed) == 0 {
		return
	}
	n := len(v.Suppressed)
	fmt.Fprintf(b, `<section class="suppressed"><h2><span class="pill pill-ok">SUPPRESSED</span> %d finding%s · no call path from your code</h2>`, n, plural(n))
	b.WriteString(`<table><thead><tr><th>package</th><th>advisory</th><th>why it is safe to deprioritize</th><th>OpenVEX</th></tr></thead><tbody>`)
	for _, f := range v.Suppressed {
		fmt.Fprintf(b, `<tr><td class="pkgcell">%s<span class="ver">@%s</span></td>`, esc(f.Component.Name), esc(f.Component.Version))
		fmt.Fprintf(b, `<td><a href="%s">%s</a>`, esc(cvePrimaryURL(f.CveMatch)), esc(advisoryID(f)))
		if t := strings.TrimSpace(f.CveMatch.Summary); t != "" {
			fmt.Fprintf(b, `<div class="sub">%s</div>`, esc(t))
		}
		reason := ""
		if f.Reachability != nil {
			reason = f.Reachability.Reason
		}
		fmt.Fprintf(b, `</td><td>%s</td><td><code>not_affected</code><div class="sub">vulnerable_code_not_in_execute_path</div></td></tr>`, esc(reason))
	}
	b.WriteString(`</tbody></table></section>`)
}

// writeOtherSection lists advisory-only verdicts (package and cve reports,
// which have no project to trace), so nothing is silently dropped.
func writeOtherSection(b *strings.Builder, v triageView) {
	if len(v.Other) == 0 {
		return
	}
	fmt.Fprintf(b, `<section class="review"><h2>Advisory verdicts · %d finding%s</h2>`, len(v.Other), plural(len(v.Other)))
	b.WriteString(`<table><thead><tr><th>package</th><th>advisory</th><th>verdict</th><th>evidence</th></tr></thead><tbody>`)
	for _, f := range v.Other {
		fmt.Fprintf(b, `<tr><td class="pkgcell">%s<span class="ver">@%s</span></td><td><a href="%s">%s</a></td><td>%s</td><td>`,
			esc(f.Component.Name), esc(f.Component.Version), esc(cvePrimaryURL(f.CveMatch)), esc(advisoryID(f)), esc(string(f.Verdict)))
		writeEvidenceChips(b, f)
		b.WriteString(`</td></tr>`)
	}
	b.WriteString(`</tbody></table></section>`)
}

// ── Exports and method ──────────────────────────────────────────────────

func writeMethodSection(b *strings.Builder, v triageView) {
	meta := v.Result.Meta
	b.WriteString(`<section class="method"><div class="cols">`)

	b.WriteString(`<div><h2>Exports</h2><ul class="plain exports">`)
	b.WriteString(`<li><code>--format json</code> automate: every finding, receipt and call path</li>`)
	b.WriteString(`<li><code>--format sarif</code> GitHub code scanning, located at the call site</li>`)
	b.WriteString(`<li><code>--format openvex</code> portable suppressions other scanners honor</li>`)
	b.WriteString(`<li><code>--format html</code> this report</li>`)
	b.WriteString(`</ul></div>`)

	b.WriteString(`<div><h2>Reproduce</h2><dl class="kv">`)
	kv := func(k, val string) {
		if val != "" {
			fmt.Fprintf(b, `<dt>%s</dt><dd>%s</dd>`, esc(k), esc(val))
		}
	}
	kv("intel snapshot", meta.SnapshotVersion)
	kv("snapshot hash", meta.SnapshotHash)
	kv("input hash", meta.InputHash)
	if r := meta.Reachability; r != nil {
		kv("analyzer", r.Analyzer)
		kv("symbols", strings.TrimSpace(r.SymbolsVersion+" "+shortHash(r.SymbolsHash)))
		files := fmt.Sprintf("%d parsed", r.FilesParsed)
		if r.FilesFailed > 0 {
			files += fmt.Sprintf(", %d failed", r.FilesFailed)
		}
		kv("app files", files)
	}
	if p := meta.VerdictPolicy; p != nil {
		kv("FIX NOW", p.Weaponized)
		kv("SUPPRESSED", p.Suppressed)
		if p.Conditional != "" {
			kv("conditional", p.Conditional)
		}
		kv("unresolved", p.Unresolved)
	}
	b.WriteString(`</dl>`)
	if len(meta.Feeds) > 0 {
		b.WriteString(`<table class="feeds"><thead><tr><th>feed</th><th>last success</th><th>content</th></tr></thead><tbody>`)
		for _, fs := range meta.Feeds {
			fmt.Fprintf(b, `<tr><td>%s</td><td>%s</td><td>%s</td></tr>`, esc(fs.Name), esc(fs.LastSuccessAt), esc(shortHash(fs.ContentSHA256)))
		}
		b.WriteString(`</tbody></table>`)
	}
	b.WriteString(`<p class="dim">Set <code>SOURCE_DATE_EPOCH</code> and rerun against the same snapshot to get byte-identical output.</p>`)
	b.WriteString(`</div></div>`)

	b.WriteString(`<h2>What this measures</h2><ul class="plain limits">`)
	b.WriteString(`<li>Tier 2: a call from app code to a curated vulnerable function. Not taint tracking; “reachable” is not “exploitable”.</li>`)
	b.WriteString(`<li>Calls made by other dependencies on your behalf are not traced; copies loaded by another package are never suppressed.</li>`)
	b.WriteString(`<li>Dynamic access (<code>obj[name]()</code>, computed <code>require</code>) and advisories without curated symbols stay “not ruled out”.</li>`)
	b.WriteString(`</ul>`)
	b.WriteString(`<footer>generated by depfuse · open method, deterministic output</footer>`)
	b.WriteString(`</section>`)
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// skipNote says why the suppressed queue is safe to skip.
func skipNote(fn models.Funnel) string {
	var why []string
	if fn.NotReached > 0 {
		why = append(why, fmt.Sprintf("%d not reached", fn.NotReached))
	}
	if n := fn.DevOnly - fn.DevOnlyFixNow - fn.DevOnlyReview; n > 0 {
		why = append(why, fmt.Sprintf("%d development-only", n))
	}
	if len(why) == 0 {
		return "no call path · exported as OpenVEX not_affected"
	}
	return strings.Join(why, " · ") + " · exported as OpenVEX not_affected"
}

// writeProjectsSection lists every project of a multi-project scan, worst
// first; projects with no findings share one line.
func writeProjectsSection(b *strings.Builder, v triageView) {
	ps := append([]models.ProjectSummary(nil), v.Result.Meta.Projects...)
	if len(ps) == 0 {
		return
	}
	sort.SliceStable(ps, func(i, j int) bool {
		a, c := ps[i].Summary, ps[j].Summary
		if a.FixNow != c.FixNow {
			return a.FixNow > c.FixNow
		}
		if a.Review != c.Review {
			return a.Review > c.Review
		}
		return a.Total > c.Total
	})
	var clean []string
	fmt.Fprintf(b, `<section><h2>Projects <span class="dim">%d</span></h2>`, len(ps))
	b.WriteString(`<table><thead><tr><th>project</th><th>role</th><th>packages</th><th>fix now</th><th>review</th><th>suppressed</th></tr></thead><tbody>`)
	for _, p := range ps {
		role := ""
		if p.Role != nil {
			role = strings.ReplaceAll(p.Role.Kind, "-", " ")
		}
		if p.Error != "" {
			fmt.Fprintf(b, `<tr><td class="pkgcell">%s</td><td colspan="5">not scanned: %s</td></tr>`, esc(p.Label), esc(p.Error))
			continue
		}
		if p.Summary.Total == 0 {
			clean = append(clean, p.Label)
			continue
		}
		fmt.Fprintf(b, `<tr><td class="pkgcell">%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>`,
			esc(p.Label), esc(role), p.Components, p.Summary.FixNow, p.Summary.Review, p.Summary.Suppressed)
	}
	b.WriteString(`</tbody></table>`)
	if len(clean) > 0 {
		fmt.Fprintf(b, `<p class="legend">No findings in %d project%s: %s</p>`, len(clean), plural(len(clean)), esc(strings.Join(clean, ", ")))
	}
	if n := len(v.Result.Meta.SkippedLockfiles); n > 0 {
		b.WriteString(`<p class="legend">Not scanned: `)
		for i, s := range v.Result.Meta.SkippedLockfiles {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, `%s <span class="dim">(%s)</span>`, esc(s.Path), esc(s.Reason))
		}
		b.WriteString(`</p>`)
	}
	b.WriteString(`</section>`)
}
