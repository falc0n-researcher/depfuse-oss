package verdict

import (
	"fmt"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// EPSSThreshold is the EPSS score at or above which a CVE counts as
// weaponized without KEV, exploit tooling or a public PoC. FIRST's own
// guidance uses 0.1 as the "act on this" cut; it is recorded in every scan's
// verdict policy so results can be re-derived.
const EPSSThreshold = 0.10

// Policy describes the verdict rules, for ScanMeta.VerdictPolicy.
func Policy() *models.VerdictPolicy {
	return &models.VerdictPolicy{
		EPSSThreshold: EPSSThreshold,
		Compromised:   "a malicious-package advisory (OSV MAL-, or a GitHub advisory tagged CWE-506/CWE-912), or a curated sabotaged release, covers the installed version: always FIX NOW, never suppressed",
		Weaponized:    fmt.Sprintf("CISA/VulnCheck KEV, a Nuclei or Metasploit module, an Exploit-DB entry, a public PoC, or EPSS >= %.2f", EPSSThreshold),
		Suppressed:    "tier-2 analysis found no reference to the advisory's vulnerable symbols in application code (curated symbol data, every file parsed); or nothing in the project imports, names or runs the package or any package that loads it (npm lockfile v2/v3, every file read) and there is no exploit evidence; or npm's lockfile marks the package as a development dependency and there is no exploit evidence",
		Conditional:   "a weaponized finding is REVIEW instead of FIX NOW when its advisory states that only projects meeting a condition are affected (curated list) and every file read shows this project does not meet it; when the condition is met or unclear the verdict is unchanged",
		Unresolved:    "anything the analysis cannot rule out is potentially reachable and is never suppressed",
	}
}

// Weaponized reports whether exploit evidence puts a CVE in the weaponized
// set, and the signals that did it (most authoritative first).
func Weaponized(s models.Signals) (bool, []string) {
	var why []string
	if s.KEV {
		why = append(why, "KEV")
	}
	if s.Metasploit {
		why = append(why, "Metasploit module")
	}
	if s.Nuclei {
		why = append(why, "Nuclei template")
	}
	if s.ExploitDB {
		why = append(why, "Exploit-DB entry")
	}
	switch {
	case s.PoCVerified:
		why = append(why, "verified public PoC")
	case s.PoCPresent:
		why = append(why, "public PoC")
	}
	if s.EPSS >= EPSSThreshold {
		why = append(why, fmt.Sprintf("EPSS %.2f", s.EPSS))
	}
	return len(why) > 0, why
}

// CompromisedAction is the fix for a compromised version: there is no patch
// to apply, the version itself is the attack.
const CompromisedAction = "remove this version and rotate secrets on any machine that installed it"

// SabotageAction is the fix for a release its maintainer deliberately broke:
// nothing was exfiltrated, so secrets need no rotation.
const SabotageAction = "remove this version and pin the last good release"

// CompromisedReason is the verdict sentence for a compromised version.
func CompromisedReason(comp models.Component, cve models.CveMatch, s models.Signals) string {
	if s.Sabotage {
		return fmt.Sprintf("Sabotaged release — %s@%s was deliberately broken by its maintainer (%s); %s", comp.Name, comp.Version, compromisedID(cve), SabotageAction)
	}
	return fmt.Sprintf("Compromised version — %s@%s was published with malicious code (%s); %s", comp.Name, comp.Version, compromisedID(cve), CompromisedAction)
}

// ActionFor is the removal action for a compromised finding.
func ActionFor(s models.Signals) string {
	if s.Sabotage {
		return SabotageAction
	}
	return CompromisedAction
}

// compromisedID names the malware record: a MAL- id when there is one,
// else the OSV or GitHub id (the CVE, if any, describes the same malware
// less specifically).
func compromisedID(cve models.CveMatch) string {
	for _, id := range append([]string{cve.OSVID}, cve.Aliases...) {
		if strings.HasPrefix(id, "MAL-") {
			return id
		}
	}
	for _, id := range []string{cve.OSVID, cve.GHSAID} {
		if id != "" {
			return id
		}
	}
	return cve.AdvisoryID()
}

// Compute assigns the triage verdict for a project-scan finding:
//
//	REVIEW      weaponized, but the project clearly does not meet the condition
//	            the advisory states for being affected (checked before the
//	            FIX NOW rules below, after the compromised rule)
//	FIX NOW     compromised version (malicious-package advisory), always
//	SUPPRESSED  reachability analysis proved the vulnerable code unreached
//	FIX NOW     not loaded (no file imports, names or runs it), but weaponized:
//	            a missed loader would expose it
//	FIX NOW     development dependency only (npm's dev flag), and weaponized:
//	            it runs on developer and CI machines, which hold secrets
//	SUPPRESSED  development dependency only, no weaponization signal
//	FIX NOW     not proven unreached, and weaponized
//	REVIEW      not proven unreached, no weaponization signal
//
// A nil reach (analysis did not run) is treated as potentially reachable, so
// it can never produce SUPPRESSED. The confidence band never changes the
// verdict; it appends a caveat when FIX NOW rests on a single low-trust source.
func Compute(comp models.Component, cve models.CveMatch, class models.Classification, reach *models.Reachability) (models.Verdict, string) {
	pkg := comp.Name + "@" + comp.Version
	// Checked before reachability: malicious code runs from install scripts
	// and module load, so "the vulnerable function is never called" does not
	// apply. Unknown beats wrong; this can never be suppressed.
	if class.Signals.Malicious || cve.IsMalicious() {
		return models.VerdictFixNow, CompromisedReason(comp, cve, class.Signals)
	}
	// The advisory says only projects meeting its condition are affected, and
	// this one clearly does not: exploit evidence alone no longer makes it
	// urgent. It stays open, because one flag would meet the condition. A
	// finding proven unreached is suppressed below as usual.
	if reach.ConditionNotMet() && (reach.Status != models.ReachNotReached || reach.NotLoaded()) {
		if weaponized, why := Weaponized(class.Signals); weaponized {
			return models.VerdictReview, fmt.Sprintf("Weaponized (%s), but the advisory only affects a project where %s, and this one does not meet that: %s — schedule the %s upgrade", strings.Join(why, ", "), reach.Condition.Text, reach.Condition.Detail, pkg)
		}
	}
	// Not loaded rests on finding every loader by name; a missed one (a
	// phantom dependency, a global tool) would expose the package, so exploit
	// evidence keeps it FIX NOW.
	if reach.NotLoaded() {
		if weaponized, why := Weaponized(class.Signals); weaponized {
			reason := fmt.Sprintf("Nothing in the project appears to load %s, but it is weaponized (%s)%s — remove the unused dependency or patch it first", pkg, strings.Join(why, ", "), conditionClause(reach))
			return models.VerdictFixNow, withConfidenceCaveat(reason, class.Band)
		}
	}
	if reach != nil && reach.Status == models.ReachNotReached {
		return models.VerdictSuppressed, fmt.Sprintf("Not reached — %s; OpenVEX not_affected (vulnerable_code_not_in_execute_path)", lowerFirst(trimReason(reach.Reason)))
	}
	if reach != nil && reach.Status == models.ReachNotInProduction {
		if weaponized, why := Weaponized(class.Signals); weaponized {
			reason := fmt.Sprintf("Development dependency only, so not in production, but it runs on developer and CI machines and is weaponized (%s)%s — patch %s first", strings.Join(why, ", "), conditionClause(reach), pkg)
			return models.VerdictFixNow, withConfidenceCaveat(reason, class.Band)
		}
		return models.VerdictSuppressed, fmt.Sprintf("Not in production — %s No exploit signal; OpenVEX not_affected (component_not_present)", trimReason(reach.Reason)+".")
	}
	where := reachClause(reach)
	if weaponized, why := Weaponized(class.Signals); weaponized {
		reason := fmt.Sprintf("%s and weaponized (%s)%s — patch %s first", where, strings.Join(why, ", "), conditionClause(reach), pkg)
		return models.VerdictFixNow, withConfidenceCaveat(reason, class.Band)
	}
	exploit := "no exploit signal"
	if class.Signals.EPSS > 0 {
		exploit = fmt.Sprintf("no exploit signal (EPSS %.2f, below %.2f)", class.Signals.EPSS, EPSSThreshold)
	}
	return models.VerdictReview, fmt.Sprintf("%s, %s — schedule the %s upgrade", where, exploit, pkg)
}

// conditionClause says where the project meets the advisory's condition.
func conditionClause(r *models.Reachability) string {
	if r == nil || r.Condition == nil || r.Condition.Status != models.ConditionMet {
		return ""
	}
	c := fmt.Sprintf("; the project meets the advisory's condition, %s", r.Condition.Detail)
	if w := r.Condition.Where(); w != "" {
		c += " (" + w + ")"
	}
	return c
}

func reachClause(r *models.Reachability) string {
	if r == nil {
		return "Reachability not analyzed (treated as potentially reachable)"
	}
	if r.Status == models.ReachReachable {
		if site := firstSite(r); site != "" {
			return "Reachable (" + site + ")"
		}
		return "Reachable"
	}
	return "Potentially reachable (" + lowerFirst(trimReason(r.Reason)) + ")"
}

// trimReason drops the trailing period and the "treated as reachable" tail
// the reachability pass appends, which the verdict sentence already implies.
func trimReason(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSuffix(s, " — treated as reachable")
	return s
}

// firstSite renders the app-code call site of the first call path (the last
// app-file step, nearest the vulnerable symbol, not the import) as
// "file:line → symbol".
func firstSite(r *models.Reachability) string {
	if len(r.CallPaths) == 0 {
		return ""
	}
	steps := r.CallPaths[0].Steps
	var file string
	if st, ok := r.CallPaths[0].CallSite(); ok {
		file = st.File
		if st.Line > 0 {
			file = fmt.Sprintf("%s:%d", st.File, st.Line)
		}
	}
	sym := steps[len(steps)-1].Symbol
	if file == "" || strings.Contains(sym, steps[0].File) {
		return sym // file triggers already name the file
	}
	return file + " → " + sym
}

func lowerFirst(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	r := []rune(s)
	if len(r) > 1 && r[1] >= 'A' && r[1] <= 'Z' {
		return s // acronym, e.g. "KEV ..."
	}
	if r[0] >= 'A' && r[0] <= 'Z' {
		r[0] += 'a' - 'A'
	}
	return string(r)
}

// ComputeAdvisory returns a scope-free action for advisory-only lookups (the
// `cve` command), where there is no prod/dev placement to ground a release-gate
// decision. The action reflects patch urgency derived from the priority alone.
func ComputeAdvisory(class models.Classification) (models.Verdict, string) {
	priority, band := class.Priority, class.Band
	if class.Signals.Sabotage {
		return models.VerdictPatchNow, "Sabotaged release — deliberately broken by its maintainer; " + SabotageAction
	}
	if class.Signals.Malicious {
		return models.VerdictPatchNow, "Compromised version — published with malicious code; " + CompromisedAction
	}
	switch priority {
	case models.PriorityP0:
		return models.VerdictPatchNow, withConfidenceCaveat("P0 actively exploited (VulnCheck KEV) — patch now wherever this package is used", band)
	case models.PriorityP1:
		return models.VerdictPatchNow, withConfidenceCaveat("P1 weaponized — patch now wherever this package is used", band)
	case models.PriorityP2:
		return models.VerdictPatchSoon, withConfidenceCaveat("P2 exploit available — patch soon when this package is in your dependency tree", band)
	default:
		return models.VerdictWatch, "No known exploit — monitor; reassess if a lockfile match appears"
	}
}

// withConfidenceCaveat appends a verification note when an actionable verdict
// rests on a single low-trust source.
func withConfidenceCaveat(reason string, band models.ConfidenceBand) string {
	if band == models.ConfidenceLow {
		return reason + " (low confidence — single unverified source, confirm before acting)"
	}
	return reason
}

// ShouldFailCI reports whether a finding's verdict is in the --fail-on set.
func ShouldFailCI(f models.Finding, failOn map[models.Verdict]bool) bool {
	return failOn[f.Verdict]
}

// DefaultFailOn is the --fail-on default: only reachable ∩ weaponized fails CI.
const DefaultFailOn = "fix-now"

// ParseFailOn parses a comma-separated list of verdicts that fail CI:
// fix-now, review, suppressed, or none. Empty means DefaultFailOn.
func ParseFailOn(s string) (map[models.Verdict]bool, error) {
	if strings.TrimSpace(s) == "" {
		s = DefaultFailOn
	}
	out := map[models.Verdict]bool{}
	for _, part := range strings.Split(s, ",") {
		key := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(part)))
		switch key {
		case "fixnow":
			out[models.VerdictFixNow] = true
		case "review":
			out[models.VerdictReview] = true
		case "suppressed":
			out[models.VerdictSuppressed] = true
		case "none", "":
		default:
			return nil, fmt.Errorf("--fail-on: unknown verdict %q (use fix-now, review, suppressed or none)", strings.TrimSpace(part))
		}
	}
	return out, nil
}
