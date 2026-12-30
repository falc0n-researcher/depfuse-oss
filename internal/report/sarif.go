package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool         `json:"tool"`
	Results    []sarifResult     `json:"results"`
	Properties map[string]string `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	FullDescription struct {
		Text string `json:"text"`
	} `json:"fullDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	CodeFlows           []sarifCodeFlow   `json:"codeFlows,omitempty"`
	Suppressions        []sarifSuppress   `json:"suppressions,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
	Message          *sarifMessage `json:"message,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifCodeFlow struct {
	Message     *sarifMessage     `json:"message,omitempty"`
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
}

type sarifSuppress struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// RenderSARIF writes SARIF 2.1.0 for GitHub Code Scanning and compatible tools.
// Result levels follow the verdict (FIX NOW error, REVIEW warning); SUPPRESSED
// findings carry a SARIF suppression so code scanning shows them as closed.
// A reachable finding is located at its first app call site and carries every
// call path as a code flow.
func RenderSARIF(w io.Writer, result models.ScanResult, toolVersion string) error {
	if toolVersion == "" {
		toolVersion = "0.0.0"
	}

	rules := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(result.Findings))

	for _, f := range result.Findings {
		ruleID := canonicalRuleID(f)
		if _, ok := rules[ruleID]; !ok {
			rule := sarifRule{
				ID:         ruleID,
				Name:       ruleID,
				Properties: map[string]any{"security-severity": tierSeverity(f.Classification.Priority), "tags": []string{"security", "dependency", "npm"}},
			}
			rule.ShortDescription.Text = firstNonEmpty(f.CveMatch.Summary, ruleID)
			rule.FullDescription.Text = firstNonEmpty(f.CveMatch.Details, f.CveMatch.Summary, ruleID)
			rule.DefaultConfiguration.Level = "warning"
			rules[ruleID] = rule
		}

		msg := fmt.Sprintf("%s in %s@%s — %s (%s)",
			ruleID, f.Component.Name, f.Component.Version, f.Verdict, f.Classification.Priority)
		if f.VerdictReason != "" {
			msg += ": " + f.VerdictReason
		}

		res := sarifResult{
			RuleID:    ruleID,
			Level:     sarifVerdictLevel(f.Verdict),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{primaryLocation(f, scanRootFor(result.Meta, f))},
			CodeFlows: codeFlows(f),
			PartialFingerprints: map[string]string{
				"depfuseFinding/v1": contentHash([]string{ruleID, componentPURL(f.Component), f.Component.InstallPath}),
			},
			Properties: map[string]string{
				"level":          f.Classification.Priority.String(),
				"verdict":        string(f.Verdict),
				"package":        f.Component.Name,
				"version":        f.Component.Version,
				"purl":           componentPURL(f.Component),
				"scope":          string(f.Component.Scope),
				"exposureNote":   f.ExposureNote,
				"dependencyPath": strings.Join(f.Component.Path, " → "),
			},
		}
		if f.Reachability != nil {
			res.Properties["reachability"] = string(f.Reachability.Status)
			res.Properties["vex"] = VEXStatus(f)
		}
		if f.Verdict == models.VerdictSuppressed {
			res.Suppressions = []sarifSuppress{{
				Kind:          "external",
				Status:        "accepted",
				Justification: "OpenVEX not_affected / " + VEXJustificationNotInExecutePath + ": " + reachReason(f),
			}}
		}
		results = append(results, res)
	}

	ruleList := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    "Depfuse",
					Version: toolVersion,
					Rules:   ruleList,
				},
			},
			Results:    results,
			Properties: coverageProperties(result.Meta.Coverage),
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func reachReason(f models.Finding) string {
	if f.Reachability == nil {
		return ""
	}
	return f.Reachability.Reason
}

// primaryLocation is the first app-code call site for a reachable finding,
// else the manifest that declares the dependency.
func primaryLocation(f models.Finding, scanRoot string) sarifLocation {
	if f.Reachability != nil && f.Reachability.Status == models.ReachReachable {
		for _, p := range f.Reachability.CallPaths {
			if st, ok := p.CallSite(); ok {
				return stepLocation(st)
			}
		}
	}
	uri := "package.json"
	if f.Component.Manifest != "" {
		uri = relToRoot(f.Component.Manifest, scanRoot)
	}
	return sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(uri)}}}
}

// relToRoot makes an absolute manifest path relative to the scan root so
// code scanning can map it onto the repository; paths outside the root are
// returned unchanged.
func relToRoot(path, root string) string {
	if !filepath.IsAbs(path) || root == "" {
		return path
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return path
	}
	rel, err := filepath.Rel(absRoot, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return rel
}

func stepLocation(st models.CallStep) sarifLocation {
	loc := sarifLocation{
		PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(st.File)}},
		Message:          &sarifMessage{Text: st.Symbol},
	}
	if st.Line > 0 {
		loc.PhysicalLocation.Region = &sarifRegion{StartLine: st.Line, StartColumn: st.Column}
	}
	return loc
}

// codeFlows renders each call path's app-code hops as a SARIF thread flow.
// Package-internal hops (no file) are folded into the final hop's message.
func codeFlows(f models.Finding) []sarifCodeFlow {
	if f.Reachability == nil || f.Reachability.Status != models.ReachReachable {
		return nil
	}
	var flows []sarifCodeFlow
	for _, p := range f.Reachability.CallPaths {
		var locs []sarifThreadFlowLocation
		for _, st := range p.Steps {
			if st.File == "" {
				if n := len(locs); n > 0 {
					m := locs[n-1].Location.Message
					m.Text += " → " + st.Symbol
				}
				continue
			}
			locs = append(locs, sarifThreadFlowLocation{Location: stepLocation(st)})
		}
		if len(locs) > 0 {
			flows = append(flows, sarifCodeFlow{ThreadFlows: []sarifThreadFlow{{Locations: locs}}})
		}
	}
	return flows
}

// coverageProperties surfaces scan coverage on the SARIF run so a viewer
// doesn't mistake a clean results list for complete coverage.
func coverageProperties(cov *models.ScanCoverageMeta) map[string]string {
	if cov == nil {
		return nil
	}
	props := map[string]string{
		"coverageStatus":      cov.Status,
		"coverageMessage":     cov.Message,
		"unresolvedCount":     fmt.Sprintf("%d", cov.UnresolvedCount),
		"peerDependencyCount": fmt.Sprintf("%d", cov.PeerDependencyCount),
	}
	if cov.SnapshotMode != "" {
		props["snapshotMode"] = cov.SnapshotMode
	}
	return props
}

func canonicalRuleID(f models.Finding) string {
	if id := strings.TrimSpace(f.CveMatch.CVEID); strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, a := range f.CveMatch.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	if f.CveMatch.GHSAID != "" {
		return f.CveMatch.GHSAID
	}
	if strings.HasPrefix(f.CveMatch.CVEID, "GHSA-") {
		return f.CveMatch.CVEID
	}
	if f.CveMatch.OSVID != "" {
		return f.CveMatch.OSVID
	}
	return f.CveMatch.CVEID
}

func sarifVerdictLevel(v models.Verdict) string {
	switch v {
	case models.VerdictFixNow, models.VerdictPatchNow:
		return "error"
	case models.VerdictReview, models.VerdictPatchSoon:
		return "warning"
	default:
		return "note"
	}
}

func tierSeverity(tier models.Priority) string {
	switch tier {
	case models.PriorityP0:
		return "9.5"
	case models.PriorityP1:
		return "8.0"
	case models.PriorityP2:
		return "6.0"
	case models.PriorityP3:
		return "4.0"
	default:
		return "0.1"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// scanRootFor is the directory a finding's paths are relative to: the scan
// root, or in a multi-project scan the input its project was found in.
func scanRootFor(meta models.ScanMeta, f models.Finding) string {
	if f.Project != "" {
		for _, p := range meta.Projects {
			if p.Label == f.Project && p.Root != "" {
				return p.Root
			}
		}
	}
	return meta.InputPath
}
