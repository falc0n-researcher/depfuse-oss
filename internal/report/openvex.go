package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// OpenVEX document and statement shapes (spec v0.2.0,
// https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md).

const openVEXContext = "https://openvex.dev/ns/v0.2.0"

// OpenVEX statuses and the justifications depfuse can prove.
const (
	VEXNotAffected        = "not_affected"
	VEXAffected           = "affected"
	VEXUnderInvestigation = "under_investigation"

	VEXJustificationNotInExecutePath = "vulnerable_code_not_in_execute_path"
	VEXJustificationNotPresent       = "component_not_present"
)

// VEXDocument is part of an OpenVEX v0.2.0 document.
type VEXDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Role       string         `json:"role,omitempty"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Tooling    string         `json:"tooling,omitempty"`
	Statements []VEXStatement `json:"statements"`
}

// VEXStatement is part of an OpenVEX v0.2.0 document.
type VEXStatement struct {
	Vulnerability   VEXVulnerability `json:"vulnerability"`
	Products        []VEXProduct     `json:"products"`
	Status          string           `json:"status"`
	StatusNotes     string           `json:"status_notes,omitempty"`
	Justification   string           `json:"justification,omitempty"`
	ImpactStatement string           `json:"impact_statement,omitempty"`
	ActionStatement string           `json:"action_statement,omitempty"`
}

// VEXVulnerability is part of an OpenVEX v0.2.0 document.
type VEXVulnerability struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

// VEXProduct is part of an OpenVEX v0.2.0 document.
type VEXProduct struct {
	ID            string         `json:"@id"`
	Subcomponents []VEXComponent `json:"subcomponents,omitempty"`
}

// VEXComponent is part of an OpenVEX v0.2.0 document.
type VEXComponent struct {
	ID string `json:"@id"`
}

// VEXStatus maps a finding's reachability to an OpenVEX status. Only a
// tier-2 "not reached" result is claimed as not_affected; anything the
// analysis could not rule out stays under_investigation.
func VEXStatus(f models.Finding) string {
	// A compromised version is affected whatever reachability says.
	if f.Classification.Signals.Malicious {
		return VEXAffected
	}
	if f.Reachability == nil {
		return VEXUnderInvestigation
	}
	switch f.Reachability.Status {
	case models.ReachNotReached:
		// A weaponized package that nothing appears to load stays FIX NOW,
		// so it is not declared unaffected.
		if f.Reachability.NotLoaded() && f.Verdict != models.VerdictSuppressed {
			return VEXUnderInvestigation
		}
		return VEXNotAffected
	case models.ReachNotInProduction:
		// Left out of a production install. With exploit evidence it stays
		// FIX NOW for developer machines, so it is not declared unaffected.
		if f.Verdict == models.VerdictSuppressed {
			return VEXNotAffected
		}
		return VEXUnderInvestigation
	case models.ReachReachable:
		return VEXAffected
	default:
		return VEXUnderInvestigation
	}
}

// vexRank orders statuses from most to least conservative; when several
// installed copies share one purl, the most conservative status wins.
func vexRank(status string) int {
	switch status {
	case VEXAffected:
		return 0
	case VEXUnderInvestigation:
		return 1
	default:
		return 2
	}
}

// RenderOpenVEX writes an OpenVEX document with one statement per
// (vulnerability, package version). Output is deterministic: statements are
// sorted, the timestamp is the scan's, and the document @id is derived from
// the statement content.
func RenderOpenVEX(w io.Writer, result models.ScanResult, toolVersion string) error {
	doc := BuildOpenVEX(result, toolVersion)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// BuildOpenVEX assembles the OpenVEX document for a scan result.
func BuildOpenVEX(result models.ScanResult, toolVersion string) VEXDocument {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	// A multi-project scan states each project's products apart.
	type key struct{ project, vuln, purl string }
	picked := map[key]models.Finding{}
	var order []key
	for _, f := range result.Findings {
		k := key{f.Project, canonicalRuleID(f), componentPURL(f.Component)}
		prev, seen := picked[k]
		if !seen {
			order = append(order, k)
			picked[k] = f
			continue
		}
		if vexRank(VEXStatus(f)) < vexRank(VEXStatus(prev)) {
			picked[k] = f
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].project != order[j].project {
			return order[i].project < order[j].project
		}
		if order[i].vuln != order[j].vuln {
			return order[i].vuln < order[j].vuln
		}
		return order[i].purl < order[j].purl
	})

	statements := make([]VEXStatement, 0, len(order))
	for _, k := range order {
		statements = append(statements, vexStatementFor(picked[k], k.vuln, k.purl, productFor(result.Meta, k.project)))
	}

	tooling := "depfuse " + toolVersion
	if r := result.Meta.Reachability; r != nil {
		tooling += fmt.Sprintf(" · %s · symbols %s", r.Analyzer, r.SymbolsVersion)
	}
	ts := result.Meta.Timestamp
	if ts.IsZero() {
		ts = time.Unix(0, 0)
	}
	doc := VEXDocument{
		Context:    openVEXContext,
		Author:     "depfuse",
		Role:       "automated reachability triage",
		Timestamp:  ts.UTC().Format(time.RFC3339),
		Version:    1,
		Tooling:    tooling,
		Statements: statements,
	}
	doc.ID = "https://openvex.dev/docs/public/depfuse-" + contentHash(statements)
	return doc
}

func vexStatementFor(f models.Finding, vuln, pkgPURL string, project *models.ProjectRef) VEXStatement {
	st := VEXStatement{
		Vulnerability: VEXVulnerability{Name: vuln, Aliases: vexAliases(f.CveMatch, vuln)},
		Status:        VEXStatus(f),
	}
	if project != nil && project.PURL != "" && project.PURL != pkgPURL {
		st.Products = []VEXProduct{{ID: project.PURL, Subcomponents: []VEXComponent{{ID: pkgPURL}}}}
	} else {
		st.Products = []VEXProduct{{ID: pkgPURL}}
	}
	reason := ""
	if f.Reachability != nil {
		reason = strings.TrimSpace(f.Reachability.Reason)
	}
	switch st.Status {
	case VEXNotAffected:
		st.Justification = VEXJustificationNotInExecutePath
		if f.Reachability.Status == models.ReachNotInProduction {
			st.Justification = VEXJustificationNotPresent
		}
		st.ImpactStatement = reason
		if syms := f.Reachability.Symbols; len(syms) > 0 {
			st.ImpactStatement += " Vulnerable symbols checked: " + strings.Join(syms, ", ") + "."
		}
	case VEXAffected:
		st.ActionStatement = vexAction(f)
		st.StatusNotes = strings.TrimSpace(fmt.Sprintf("%s %s", f.Verdict, reason))
		if f.Classification.Signals.Malicious {
			st.StatusNotes = strings.TrimSpace(fmt.Sprintf("%s %s", f.Verdict, f.VerdictReason))
		}
	default:
		if reason == "" {
			reason = "Reachability was not analyzed for this finding."
		}
		st.StatusNotes = reason
	}
	return st
}

func vexAction(f models.Finding) string {
	if f.Classification.Signals.Sabotage {
		return "Remove " + f.Component.Name + "@" + f.Component.Version + ": its maintainer deliberately broke this release. Pin the last good release."
	}
	if f.Classification.Signals.Malicious {
		return "Remove " + f.Component.Name + "@" + f.Component.Version + ": it was published with malicious code. Rotate secrets on any machine that installed it."
	}
	if f.Remediation != nil {
		return f.Remediation.UpgradeLine(f.Component.Name)
	}
	return "Upgrade " + f.Component.Name + " to a version outside the advisory's affected range"
}

func vexAliases(cve models.CveMatch, name string) []string {
	seen := map[string]bool{name: true, "": true}
	var out []string
	for _, id := range append([]string{cve.CVEID, cve.GHSAID, cve.OSVID}, cve.Aliases...) {
		id = strings.TrimSpace(id)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func componentPURL(c models.Component) string {
	if c.PURL != "" {
		return c.PURL
	}
	name := c.Name
	if strings.HasPrefix(name, "@") {
		name = "%40" + name[1:]
	}
	return "pkg:npm/" + name + "@" + c.Version
}

func contentHash(v any) string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// productFor is the product a statement is about: the scanned project, or in
// a multi-project scan the finding's own project.
func productFor(meta models.ScanMeta, project string) *models.ProjectRef {
	if project == "" {
		return meta.Project
	}
	for _, p := range meta.Projects {
		if p.Label == project {
			return p.Project
		}
	}
	return nil
}
