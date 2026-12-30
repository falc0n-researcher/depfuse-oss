package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Priority is the exploitability classification (P0 = most severe).
type Priority int

const (
	PriorityP0 Priority = 0 // actively exploited in the wild (VulnCheck KEV)
	PriorityP1 Priority = 1 // weaponized — Nuclei/Metasploit/verified PoC
	PriorityP2 Priority = 2 // public proof-of-concept only
	PriorityP3 Priority = 3 // matched, no exploit signal indexed
	PriorityP4 Priority = 4 // no signal and low exploitation likelihood
)

func (p Priority) String() string {
	switch p {
	case PriorityP0:
		return "P0"
	case PriorityP1:
		return "P1"
	case PriorityP2:
		return "P2"
	case PriorityP3:
		return "P3"
	case PriorityP4:
		return "P4"
	default:
		return "P?"
	}
}

// Label returns a human-readable description of the priority level.
func (p Priority) Label() string {
	switch p {
	case PriorityP0:
		return "Actively Exploited"
	case PriorityP1:
		return "Weaponized"
	case PriorityP2:
		return "Exploit Available"
	case PriorityP3:
		return "Low Exploitability"
	case PriorityP4:
		return "Hygiene Fix"
	default:
		return "Unknown"
	}
}

// MarshalJSON encodes priority as P0–P4.
func (p Priority) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}

// UnmarshalJSON accepts P0–P4 codes, legacy names, or numeric 0–4.
func (p *Priority) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*p = ParsePriority(s)
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*p = Priority(n)
		return nil
	}
	return fmt.Errorf("invalid priority JSON: %s", string(data))
}

// ParsePriority maps a priority code or legacy level name to Priority.
func ParsePriority(s string) Priority {
	switch strings.TrimSpace(s) {
	case "P0", "p0", "T0", "t0", "0",
		"Exploited", "exploited", "Actively Exploited", "actively exploited":
		return PriorityP0
	case "P1", "p1", "T1", "t1", "1",
		"Exploit-Ready", "exploit-ready", "Weaponized", "weaponized":
		return PriorityP1
	case "P2", "p2", "T2", "t2", "2",
		"PoC", "poc", "Exploit Available", "exploit available":
		return PriorityP2
	case "P3", "p3", "T3", "t3", "3",
		"Watch", "watch", "Low Exploitability", "low exploitability":
		return PriorityP3
	case "P4", "p4", "T4", "t4", "4",
		"Quiet", "quiet", "Hygiene Fix", "hygiene fix":
		return PriorityP4
	default:
		return PriorityP4
	}
}

// Verdict is the deterministic triage bucket for a finding. Project scans
// combine tier-2 reachability with exploit evidence:
//
//	FIX NOW    reachable (or not provably unreachable) AND weaponized
//	REVIEW     reachable (or not provably unreachable), no weaponization signal
//	SUPPRESSED tier-2 analysis found no call path into the vulnerable code
//
// SUPPRESSED is exported to OpenVEX as not_affected /
// vulnerable_code_not_in_execute_path. It is unrelated to the ignore-file
// mechanism, whose findings land in ScanResult.Suppressed.
type Verdict string

const (
	VerdictFixNow     Verdict = "FIX NOW"
	VerdictReview     Verdict = "REVIEW"
	VerdictSuppressed Verdict = "SUPPRESSED"

	// Advisory verdicts are used for scope-free lookups (`cve` command), where
	// there is no project source to assess reachability against. They describe
	// patch urgency, not a triage bucket.
	VerdictPatchNow  Verdict = "PATCH NOW"
	VerdictPatchSoon Verdict = "PATCH SOON"
	VerdictWatch     Verdict = "WATCH"
)

// IsAction reports whether a verdict asks a developer to patch (used to
// group findings in reports).
func (v Verdict) IsAction() bool {
	switch v {
	case VerdictFixNow, VerdictPatchNow, VerdictPatchSoon:
		return true
	default:
		return false
	}
}

// Rank orders verdicts for sorting: lower is more urgent.
func (v Verdict) Rank() int {
	switch v {
	case VerdictFixNow, VerdictPatchNow:
		return 0
	case VerdictPatchSoon:
		return 1
	case VerdictReview:
		return 2
	case VerdictWatch:
		return 3
	case VerdictSuppressed:
		return 4
	default:
		return 5
	}
}

// Citation backs a factual claim in a briefing.
type Citation struct {
	Claim  string `json:"claim"`
	Source Source `json:"source"`
	URL    string `json:"url,omitempty"`
	Title  string `json:"title,omitempty"`
}

// Classification is the exploit-risk assessment for a CVE.
type Classification struct {
	Priority   Priority       `json:"priority"`
	Confidence float64        `json:"confidence"`
	Band       ConfidenceBand `json:"confidenceBand"`
	Freshness  time.Time      `json:"freshness"`
	Evidence   []Citation     `json:"evidence"`
	Signals    Signals        `json:"signals"`
}

// ConfidenceBand is the human-readable bucket for a confidence score. It
// reflects how many sources corroborate the evidence and how authoritative
// they are — a single low-trust source lands in Low, three authoritative
// sources in High.
type ConfidenceBand string

const (
	ConfidenceHigh   ConfidenceBand = "High"
	ConfidenceMedium ConfidenceBand = "Medium"
	ConfidenceLow    ConfidenceBand = "Low"
)

// BandFor maps a confidence score to its band.
func BandFor(confidence float64) ConfidenceBand {
	switch {
	case confidence >= 0.85:
		return ConfidenceHigh
	case confidence >= 0.6:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

// Signals summarizes raw intelligence inputs.
type Signals struct {
	KEV         bool    `json:"kev"`
	EPSS        float64 `json:"epss,omitempty"`
	Nuclei      bool    `json:"nuclei"`
	Metasploit  bool    `json:"metasploit"`
	ExploitDB   bool    `json:"exploitdb"`
	PoCVerified bool    `json:"pocVerified"`
	PoCPresent  bool    `json:"pocPresent"`
	// Malicious: the matched version was published with malicious code.
	Malicious bool `json:"malicious,omitempty"`
	// Sabotage: a Malicious release its own maintainer deliberately broke
	// (curated list). Remove it; nothing was stolen, so no secret rotation.
	Sabotage bool `json:"sabotage,omitempty"`
}

// Finding is a complete scan result row.
type Finding struct {
	// Project is the label of the project the finding belongs to in a
	// multi-project scan (see ScanMeta.Projects).
	Project           string           `json:"project,omitempty"`
	Component         Component        `json:"component"`
	CveMatch          CveMatch         `json:"cve"`
	Classification    Classification   `json:"classification"`
	Remediation       *Remediation     `json:"remediation,omitempty"`
	Verdict           Verdict          `json:"verdict"`
	VerdictReason     string           `json:"verdictReason"`
	Receipts          []VerdictReceipt `json:"receipts,omitempty"`
	Briefing          string           `json:"briefing,omitempty"`
	ExposureNote      string           `json:"exposureNote,omitempty"`
	Suppressed        bool             `json:"suppressed,omitempty"`
	SuppressionReason string           `json:"suppressionReason,omitempty"`
	AcceptedRisk      bool             `json:"acceptedRisk,omitempty"`
	Reopened          bool             `json:"reopened,omitempty"`
	DecisionReason    string           `json:"decisionReason,omitempty"`
	ReopenSummary     string           `json:"reopenSummary,omitempty"`
	PackageContext    *PackageContext  `json:"packageContext,omitempty"`
	Reachability      *Reachability    `json:"reachability,omitempty"`
}

// ScanMeta holds scan metadata.
type ScanMeta struct {
	Timestamp       time.Time           `json:"timestamp"`
	SnapshotVersion string              `json:"snapshotVersion,omitempty"`
	SnapshotHash    string              `json:"snapshotHash,omitempty"`
	InputPath       string              `json:"inputPath,omitempty"`
	InputHash       string              `json:"inputHash,omitempty"`
	DurationMS      int64               `json:"durationMs"`
	ComponentCount  int                 `json:"componentCount"`
	FindingCount    int                 `json:"findingCount"`
	OSVCacheHits    int                 `json:"osvCacheHits,omitempty"`
	OSVQueries      int                 `json:"osvQueries,omitempty"`
	OSVChunks       int                 `json:"osvChunks,omitempty"`
	SuppressedCount int                 `json:"suppressedCount,omitempty"`
	AcceptedCount   int                 `json:"acceptedCount,omitempty"`
	ReopenedCount   int                 `json:"reopenedCount,omitempty"`
	ResolvedPackage string              `json:"resolvedPackage,omitempty"`
	PackageNote     string              `json:"packageNote,omitempty"`
	PackageContext  *PackageContext     `json:"packageContext,omitempty"`
	DependencyTree  *DependencyTreeMeta `json:"dependencyTree,omitempty"`
	Coverage        *ScanCoverageMeta   `json:"coverage,omitempty"`
	InputMode       InputMode           `json:"inputMode,omitempty"`
	Reachability    *ReachabilityMeta   `json:"reachability,omitempty"`
	Feeds           []FeedStamp         `json:"feeds,omitempty"`
	// Project identifies the scanned application (from its root package.json),
	// used as the product in OpenVEX statements.
	Project *ProjectRef `json:"project,omitempty"`
	// Role says what the scanned project is for, when its manifest makes it
	// obvious (a docs site, release automation). A label for reports; it
	// never changes a verdict.
	Role *ProjectRole `json:"role,omitempty"`
	// VerdictPolicy records the thresholds behind FIX NOW / REVIEW /
	// SUPPRESSED so a reader can re-derive every verdict from the findings.
	VerdictPolicy *VerdictPolicy `json:"verdictPolicy,omitempty"`
	// Projects lists each project of a multi-project scan (several
	// lockfiles or repositories). Each finding names its project. Empty for
	// a single-project scan.
	Projects []ProjectSummary `json:"projects,omitempty"`
	// SkippedLockfiles are lockfiles a multi-project search found but did
	// not scan (vendored code, test fixtures), with why.
	SkippedLockfiles []SkippedLockfile `json:"skippedLockfiles,omitempty"`
}

// ProjectSummary is one project's results within a multi-project scan.
type ProjectSummary struct {
	// Label is "<input>/<path inside it>", as findings name it.
	Label string `json:"label"`
	Path  string `json:"path"`
	// Root is the directory of the input the project was found in, for
	// paths relative to the repository.
	Root       string       `json:"-"`
	Project    *ProjectRef  `json:"project,omitempty"`
	Role       *ProjectRole `json:"role,omitempty"`
	Components int          `json:"componentCount"`
	Summary    ScanSummary  `json:"summary"`
	Coverage   string       `json:"coverage,omitempty"`
	// Error is set when the project could not be scanned; the combined
	// scan is then incomplete.
	Error string `json:"error,omitempty"`
}

// ScanCoverageMeta describes lockfile and transitive resolution completeness.
type ScanCoverageMeta struct {
	Status              string `json:"status"`
	HasLockfile         bool   `json:"hasLockfile"`
	ManifestOnly        bool   `json:"manifestOnly,omitempty"`
	UnresolvedCount     int    `json:"unresolvedCount,omitempty"`
	DirectCount         int    `json:"directCount,omitempty"`
	TransitiveCount     int    `json:"transitiveCount,omitempty"`
	TotalCount          int    `json:"totalCount,omitempty"`
	PeerDependencyCount int    `json:"peerDependencyCount,omitempty"`
	// SnapshotMode is "online" (live OSV API), "full-offline-db" (a complete
	// `depfuse collect` database used locally), "daily-bundle" (the downloaded
	// daily bundle: OSV npm, CISA KEV, EPSS), or "embedded-snapshot" (the
	// weaponized-only index bundled with the binary — quiet/non-tiering
	// advisories are not indexed until `depfuse collect` runs).
	SnapshotMode string `json:"snapshotMode,omitempty"`
	Message      string `json:"message"`
}

func (c *ScanCoverageMeta) IsIncomplete() bool {
	return c != nil && c.Status == "incomplete"
}

// DependencyTreeMeta summarizes registry-resolved transitive dependencies.
type DependencyTreeMeta struct {
	Total      int    `json:"total"`
	Direct     int    `json:"direct"`
	Transitive int    `json:"transitive"`
	Root       string `json:"root,omitempty"`
}

// InputMode identifies how the scan was invoked.
type InputMode string

const (
	InputModeCVE InputMode = "cve"
)

// ScanSummary aggregates per-priority and per-verdict counts.
type ScanSummary struct {
	Total int `json:"total"`
	P0    int `json:"p0"`
	P1    int `json:"p1"`
	P2    int `json:"p2"`
	P3    int `json:"p3"`
	P4    int `json:"p4"`
	// Per verdict.
	FixNow     int `json:"fixNow"`
	Review     int `json:"review"`
	Suppressed int `json:"suppressed"`
	// Funnel is the flagged → reachable → weaponized triage funnel. Nil for
	// scans without reachability analysis (package and CVE lookups).
	Funnel *Funnel `json:"funnel,omitempty"`
}

// Funnel counts findings at each stage of the two-stage triage filter.
// Every count is over the same findings: Flagged = Reachable +
// PotentiallyReachable + NotReached, and FixNow <= Reachable +
// PotentiallyReachable.
type Funnel struct {
	Flagged              int `json:"flagged"`
	Reachable            int `json:"reachable"`
	PotentiallyReachable int `json:"potentiallyReachable"`
	NotReached           int `json:"notReached"`
	// DevOnly counts findings on packages npm keeps out of a production
	// install (lockfile "dev" flag). They are not counted as reachable.
	DevOnly int `json:"devOnly,omitempty"`
	// DevOnlyFixNow counts the development-only findings that stay FIX NOW
	// because they are weaponized.
	DevOnlyFixNow int `json:"devOnlyFixNow,omitempty"`
	// DevOnlyReview counts the development-only findings in REVIEW: weaponized,
	// but the project does not meet the condition the advisory states.
	DevOnlyReview int `json:"devOnlyReview,omitempty"`
	// ConditionNotMet counts weaponized findings that are REVIEW because the
	// project does not meet the condition the advisory states.
	ConditionNotMet int `json:"conditionNotMet,omitempty"`
	// Weaponized counts findings with a weaponization signal regardless of
	// reachability; FixNow is the reachable ∩ weaponized intersection.
	Weaponized int `json:"weaponized"`
	FixNow     int `json:"fixNow"`
	// Compromised counts FIX NOW findings for versions published with
	// malicious code. Reachability cannot rule those out, so they are never
	// counted as notReached.
	Compromised int `json:"compromised,omitempty"`
}

// WeaponizedExposure counts P0 + P1 — dependencies with public exploit
// evidence (KEV, weaponized tooling, or a verified PoC), the buckets that
// drive FIX NOW. This is not a claim of app-level reachability.
func (s ScanSummary) WeaponizedExposure() int { return s.P0 + s.P1 }

// Backlog counts P3 + P4 — no actionable exploit signal.
func (s ScanSummary) Backlog() int { return s.P3 + s.P4 }

// ProjectRef names the scanned application.
type ProjectRef struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl"`
}

// SkippedLockfile is a lockfile a multi-project scan found but did not scan.
type SkippedLockfile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Project roles.
const (
	RoleDocsSite       = "docs-site"
	RoleReleaseTooling = "release-tooling"
)

// ProjectRole is what a scanned project is for, with the evidence.
type ProjectRole struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// VerdictPolicy is the rule set a project scan used to assign verdicts.
type VerdictPolicy struct {
	// EPSSThreshold is the EPSS score at or above which a CVE counts as
	// weaponized even without KEV, exploit tooling or a public PoC.
	EPSSThreshold float64 `json:"epssThreshold"`
	Compromised   string  `json:"compromised,omitempty"`
	Weaponized    string  `json:"weaponized"`
	Conditional   string  `json:"conditional,omitempty"`
	Suppressed    string  `json:"suppressed"`
	Unresolved    string  `json:"unresolved"`
}

// CurrentSchemaVersion is the ScanResult JSON contract version. Bump it (and
// schemas/scan-result.schema.json) only on a breaking change to top-level
// field names or types — additive fields don't require a bump.
const CurrentSchemaVersion = "2.0"

// ScanResult is the full scan output.
type ScanResult struct {
	SchemaVersion string       `json:"schemaVersion"`
	Meta          ScanMeta     `json:"meta"`
	Summary       ScanSummary  `json:"summary"`
	Findings      []Finding    `json:"findings"`
	Suppressed    []Finding    `json:"suppressed,omitempty"`
	Accepted      []Finding    `json:"accepted,omitempty"`
	Watch         *WatchResult `json:"watch,omitempty"`
	Delta         *ScanDelta   `json:"delta,omitempty"`
	// Unresolved lists lockfile-pinned components that could not be resolved to
	// a concrete version and were therefore excluded from OSV matching — never
	// silently dropped. See Component.UnresolvedReason for why.
	Unresolved  []Component               `json:"unresolved,omitempty"`
	ShowIgnored bool                      `json:"-"`
	Verbose     bool                      `json:"-"`
	ShowTree    bool                      `json:"-"` // expand full shadow dep tree in CLI output
	Packages    map[string]PackageContext `json:"packages,omitempty"`
	// Components holds the full flat package list for shadow-dep rendering.
	// Excluded from JSON to keep scan output compact; use --format json --tree
	// to get full tree data via the shadowDependencies field.
	Components []Component `json:"-"`
}
