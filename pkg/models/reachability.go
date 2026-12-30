package models

import "fmt"

// ReachabilityStatus says whether a finding's vulnerable code is reached from
// the scanned application's own source.
type ReachabilityStatus string

const (
	// ReachReachable: app code references the advisory's vulnerable symbol.
	ReachReachable ReachabilityStatus = "reachable"
	// ReachPotentiallyReachable: the analysis could not rule reachability out
	// (no curated symbol data, transitive-only use, dynamic access, a binding
	// that escapes, or files that failed to parse). Treated as reachable.
	ReachPotentiallyReachable ReachabilityStatus = "potentially_reachable"
	// ReachNotReached: curated symbol data exists, every app file parsed, and
	// no reference to a vulnerable symbol was found.
	ReachNotReached ReachabilityStatus = "not_reached"
	// ReachNotInProduction: npm's lockfile marks the installed copy as a
	// development dependency, so a production install (npm ci --omit=dev)
	// leaves it out. It still runs on developer and CI machines, so exploit
	// evidence keeps it FIX NOW; without that it is suppressed.
	ReachNotInProduction ReachabilityStatus = "not_in_production"
)

// ReachabilityTier is how deep the analysis went for one finding.
type ReachabilityTier int

const (
	// TierUnknown: nothing could be analyzed (e.g. no app source found).
	TierUnknown ReachabilityTier = 0
	// TierLoaded: package-level — is the package imported at all?
	TierLoaded ReachabilityTier = 1
	// TierFunction: function-level — does app code reference the vulnerable symbol?
	TierFunction ReachabilityTier = 2
)

// IsReachable reports whether the status must be acted on as reachable.
// Anything not proven unreached counts: a false "not reached" is the
// dangerous error.
// NotLoaded reports a "not reached" result from the package-load level: no
// file imports, names or runs the package or anything that loads it. Every
// other not-reached result comes from tier-2 symbol analysis.
func (r *Reachability) NotLoaded() bool {
	return r != nil && r.Status == ReachNotReached && r.Tier == TierLoaded
}

func (s ReachabilityStatus) IsReachable() bool {
	return s != ReachNotReached && s != ReachNotInProduction
}

// Reachability is the per-finding reachability evidence.
type Reachability struct {
	Status ReachabilityStatus `json:"status"`
	Tier   ReachabilityTier   `json:"tier"`
	Reason string             `json:"reason"`
	// Symbols are the vulnerable symbols checked, e.g. "lodash.template".
	Symbols []string `json:"symbols,omitempty"`
	// SymbolSource is the curated entry the symbols came from (advisory id).
	SymbolSource string `json:"symbolSource,omitempty"`
	// CallPaths show where app code reaches the vulnerable symbol.
	CallPaths []CallPath `json:"callPaths,omitempty"`
	// Unknowns list why the analysis is incomplete for this finding.
	Unknowns []string `json:"unknowns,omitempty"`
	// Condition is the condition the advisory itself states for a project to
	// be affected, when depfuse checks it.
	Condition *AdvisoryCondition `json:"condition,omitempty"`
}

// ConditionStatus says whether a project meets an advisory's condition.
type ConditionStatus string

const (
	ConditionMet     ConditionStatus = "met"
	ConditionNotMet  ConditionStatus = "not_met"
	ConditionUnknown ConditionStatus = "unknown"
)

// AdvisoryCondition is a precondition an advisory states ("only apps that
// expose the dev server are affected") and what the project shows about it.
type AdvisoryCondition struct {
	ID     string          `json:"id"`
	Text   string          `json:"text"`
	Status ConditionStatus `json:"status"`
	Detail string          `json:"detail"`
	// File is relative to the project directory; it can start with "../"
	// when a script elsewhere in the repository starts the project.
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Source string `json:"source"` // the advisory that states the condition
}

// Where renders the evidence location as "file:line".
func (c *AdvisoryCondition) Where() string {
	if c == nil || c.File == "" || c.Line == 0 {
		if c == nil {
			return ""
		}
		return c.File
	}
	return fmt.Sprintf("%s:%d", c.File, c.Line)
}

// ConditionNotMet reports whether the project clearly does not meet the
// condition its advisory states.
func (r *Reachability) ConditionNotMet() bool {
	return r != nil && r.Condition != nil && r.Condition.Status == ConditionNotMet
}

// CallPath is one chain from app code to a vulnerable symbol, outermost first.
type CallPath struct {
	Steps []CallStep `json:"steps"`
}

// CallStep is one hop of a CallPath.
type CallStep struct {
	File   string `json:"file,omitempty"` // relative to the scan root; empty for package symbols
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	Symbol string `json:"symbol"` // e.g. "import lodash", "lodash.template"
	Code   string `json:"code,omitempty"`
}

// ReachabilityMeta records how the reachability pass ran, for reproducibility.
type ReachabilityMeta struct {
	Analyzer       string `json:"analyzer"`       // e.g. "depfuse-reach/3 (esbuild v0.28.2)"
	SymbolsVersion string `json:"symbolsVersion"` // curated symbols data version
	SymbolsHash    string `json:"symbolsHash"`    // sha256 of the curated symbols data
	// ConditionsVersion is the version of the advisory condition data.
	ConditionsVersion string `json:"conditionsVersion,omitempty"`
	FilesParsed       int    `json:"filesParsed"`
	FilesFailed       int    `json:"filesFailed"`
	// FailedFiles lists files that could not be parsed (relative paths).
	FailedFiles []string `json:"failedFiles,omitempty"`
	Message     string   `json:"message,omitempty"`
}

// FeedStamp pins one intelligence feed used by a scan, so results can be
// reproduced against the same data.
type FeedStamp struct {
	Name          string `json:"name"`
	LastSuccessAt string `json:"lastSuccessAt,omitempty"`
	ContentSHA256 string `json:"contentSha256,omitempty"`
}

// CallSite returns the app-code step nearest the vulnerable symbol: the last
// step that names a file. Earlier file steps are usually the import; this is
// the line that makes the call. ok is false when no step names a file.
func (p CallPath) CallSite() (CallStep, bool) {
	for i := len(p.Steps) - 1; i >= 0; i-- {
		if p.Steps[i].File != "" {
			return p.Steps[i], true
		}
	}
	return CallStep{}, false
}
