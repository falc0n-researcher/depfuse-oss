package verdict

import (
	"fmt"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/pkgmeta"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// BuildReceipts assembles deterministic verdict receipt bullets from
// reachability evidence, classification evidence and dependency exposure
// metadata. reach may be nil when reachability was not analyzed.
func BuildReceipts(comp models.Component, cve models.CveMatch, class models.Classification, reach *models.Reachability) []models.VerdictReceipt {
	var out []models.VerdictReceipt
	seen := map[models.ReceiptKind]bool{}
	if class.Signals.Malicious || cve.IsMalicious() {
		// Reachability does not bound malicious code, so its result is left
		// out rather than shown beside a verdict it cannot change.
		rec := models.VerdictReceipt{
			Kind:  models.ReceiptCompromised,
			Claim: fmt.Sprintf("Malicious-package advisory %s covers %s@%s: %s", compromisedID(cve), comp.Name, comp.Version, CompromisedAction),
		}
		if len(cve.References) > 0 {
			rec.URL = cve.References[0]
		}
		if class.Signals.Sabotage && len(class.Evidence) > 0 {
			// The classifier puts the curated sabotage citation first.
			rec.Claim = fmt.Sprintf("%s (%s, %s@%s): %s", class.Evidence[0].Claim, compromisedID(cve), comp.Name, comp.Version, SabotageAction)
			rec.URL = class.Evidence[0].URL
		}
		out = append(out, rec)
	} else if r, ok := reachabilityReceipt(reach); ok {
		out = append(out, r)
		if c, ok := conditionReceipt(reach.Condition); ok {
			out = append(out, c)
		}
	}

	for _, e := range class.Evidence {
		kind := receiptKindForSource(e.Source)
		if kind == "" || seen[kind] {
			continue
		}
		seen[kind] = true
		out = append(out, models.VerdictReceipt{
			Kind:  kind,
			Claim: e.Claim,
			URL:   e.URL,
		})
	}

	if class.Signals.EPSS > 0 && !seen[models.ReceiptEPSS] {
		out = append(out, models.VerdictReceipt{
			Kind:  models.ReceiptEPSS,
			Claim: epssClaim(class.Signals.EPSS),
		})
	}

	out = append(out, exposureReceipt(comp))
	return sortReceipts(out)
}

// PrependEcosystemReceipt adds npm ecosystem context before the lockfile exposure line.
func PrependEcosystemReceipt(recs []models.VerdictReceipt, comp models.Component, ctx *models.PackageContext) []models.VerdictReceipt {
	claim := pkgmeta.ReceiptClaim(comp, ctx)
	if claim == "" {
		return recs
	}
	eco := models.VerdictReceipt{Kind: models.ReceiptEcosystem, Claim: claim}
	if ctx != nil && ctx.Homepage != "" {
		eco.URL = ctx.Homepage
	}
	out := make([]models.VerdictReceipt, 0, len(recs)+1)
	out = append(out, eco)
	for _, r := range recs {
		if r.Kind != models.ReceiptEcosystem {
			out = append(out, r)
		}
	}
	return sortReceipts(out)
}

func epssClaim(score float64) string {
	if score >= EPSSThreshold {
		return fmt.Sprintf("EPSS score %.2f (at or above the %.2f weaponized threshold)", score, EPSSThreshold)
	}
	return fmt.Sprintf("EPSS score %.2f (below the %.2f weaponized threshold)", score, EPSSThreshold)
}

// reachabilityReceipt states the reachability result with its strongest
// evidence: the first call site, or why reachability could not be ruled out.
func reachabilityReceipt(r *models.Reachability) (models.VerdictReceipt, bool) {
	if r == nil {
		return models.VerdictReceipt{}, false
	}
	rec := models.VerdictReceipt{Kind: models.ReceiptReachability}
	switch r.Status {
	case models.ReachReachable:
		rec.Claim = "Reachable"
		if site := firstSite(r); site != "" {
			rec.Claim = "Reachable: " + site
		}
		if n := len(r.CallPaths); n > 1 {
			rec.Claim += fmt.Sprintf(" (+%d more call site", n-1)
			if n > 2 {
				rec.Claim += "s"
			}
			rec.Claim += ")"
		}
	case models.ReachNotReached:
		rec.Claim = "Not reached: " + lowerFirst(r.Reason)
	case models.ReachNotInProduction:
		rec.Claim = "Not in production: " + r.Reason
	default:
		rec.Claim = "Potentially reachable: " + lowerFirst(r.Reason)
	}
	return rec, true
}

// conditionReceipt states the advisory's own condition and what the project
// shows about it, citing the advisory.
func conditionReceipt(c *models.AdvisoryCondition) (models.VerdictReceipt, bool) {
	if c == nil {
		return models.VerdictReceipt{}, false
	}
	state := map[models.ConditionStatus]string{
		models.ConditionMet:     "Condition met",
		models.ConditionNotMet:  "Condition not met",
		models.ConditionUnknown: "Condition not ruled out",
	}[c.Status]
	claim := fmt.Sprintf("%s: only affects a project where %s; %s", state, c.Text, c.Detail)
	if w := c.Where(); w != "" {
		claim += " (" + w + ")"
	}
	return models.VerdictReceipt{Kind: models.ReceiptCondition, Claim: claim, URL: c.Source}, true
}

func receiptKindForSource(src models.Source) models.ReceiptKind {
	switch src {
	case models.SourceKEV:
		return models.ReceiptKEV
	case models.SourceNuclei:
		return models.ReceiptNuclei
	case models.SourceMetasploit:
		return models.ReceiptMSF
	case models.SourceExploitDB:
		return models.ReceiptEDB
	case models.SourcePoCGitHub, models.SourceVulnCheckXDB:
		return models.ReceiptPoC
	default:
		return ""
	}
}

func exposureReceipt(comp models.Component) models.VerdictReceipt {
	if len(comp.Path) > 1 {
		return models.VerdictReceipt{
			Kind:  models.ReceiptDependencyPath,
			Claim: fmt.Sprintf("Transitive via %s", dependencyPathClaim(comp)),
		}
	}
	claim := fmt.Sprintf("Lockfile confirms %s@%s", comp.Name, comp.Version)
	if comp.Manifest != "" && comp.LockfileRoot == "" {
		claim = fmt.Sprintf("Manifest confirms %s@%s", comp.Name, comp.Version)
	}
	if comp.LockfileRoot != "" {
		claim = fmt.Sprintf("%s in %s", claim, strings.TrimPrefix(comp.LockfileRoot, "./"))
	}
	return models.VerdictReceipt{
		Kind:  models.ReceiptExposure,
		Claim: claim,
	}
}

func dependencyPathClaim(comp models.Component) string {
	parts := make([]string, len(comp.Path))
	for i, name := range comp.Path {
		if i == len(comp.Path)-1 {
			parts[i] = name + "@" + comp.Version
		} else {
			parts[i] = name
		}
	}
	return strings.Join(parts, " → ")
}

func sortReceipts(in []models.VerdictReceipt) []models.VerdictReceipt {
	order := []models.ReceiptKind{
		models.ReceiptCompromised,
		models.ReceiptReachability,
		models.ReceiptCondition,
		models.ReceiptKEV,
		models.ReceiptNuclei,
		models.ReceiptMSF,
		models.ReceiptEDB,
		models.ReceiptPoC,
		models.ReceiptEPSS,
		models.ReceiptEcosystem,
		models.ReceiptDependencyPath,
		models.ReceiptExposure,
	}
	byKind := make(map[models.ReceiptKind]models.VerdictReceipt, len(in))
	for _, r := range in {
		byKind[r.Kind] = r
	}
	out := make([]models.VerdictReceipt, 0, len(in))
	for _, k := range order {
		if r, ok := byKind[k]; ok {
			out = append(out, r)
		}
	}
	return out
}
