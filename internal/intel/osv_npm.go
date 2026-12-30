package intel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/remediation"
	"github.com/falc0n-researcher/depfuse-oss/internal/semver"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// NPMAdvisory is a single OSV npm advisory entry for one affected package,
// stored in compact form for offline version-range matching.
type NPMAdvisory struct {
	Package    string        `json:"pkg"`
	ID         string        `json:"id"`
	Aliases    []string      `json:"aliases,omitempty"`
	Summary    string        `json:"summary,omitempty"`
	Severity   string        `json:"severity,omitempty"`
	Published  string        `json:"published,omitempty"`
	References []string      `json:"refs,omitempty"`
	Ranges     []NPMInterval `json:"ranges,omitempty"`
	Versions   []string      `json:"versions,omitempty"`
	Malicious  bool          `json:"mal,omitempty"`
	// compact is set by Compact: the record carries no alias index rows, to
	// keep the daily bundle small. Lookups by its own id still work.
	compact bool
}

// NPMInterval is an affected interval: [Introduced, Fixed), or
// [Introduced, LastAffected] when the advisory gives a last affected version
// instead of a fix. With neither, every version from Introduced on.
type NPMInterval struct {
	Introduced   string `json:"i,omitempty"`
	Fixed        string `json:"f,omitempty"`
	LastAffected string `json:"l,omitempty"`
	// Below ends an interval that has no fix: affected versions are < Below.
	// It is not a fixed version. See closeOpenRanges.
	Below string `json:"b,omitempty"`
}

// --- OSV export parsing ---

type osvExportRecord struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Published string   `json:"published"`
	Severity  []struct {
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
		Versions         []string `json:"versions"`
		DatabaseSpecific struct {
			// LastKnown is GitHub's own range when no fix is published for
			// it, such as "< 4.0.0". OSV's events leave that range open.
			LastKnown string `json:"last_known_affected_version_range"`
		} `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Withdrawn        string `json:"withdrawn"`
	DatabaseSpecific struct {
		CWEIDs []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

// ParseOSVNPMZip parses an OSV ecosystem export (all.zip) into per-package
// advisory records. Each affected npm package in each advisory yields one row.
func ParseOSVNPMZip(data []byte) ([]NPMAdvisory, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var out []NPMAdvisory
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		var rec osvExportRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue // skip malformed entries rather than aborting the whole import
		}
		out = append(out, advisoriesFromRecord(rec)...)
	}
	return out, nil
}

func advisoriesFromRecord(rec osvExportRecord) []NPMAdvisory {
	if rec.ID == "" || rec.Withdrawn != "" {
		return nil
	}
	// Malicious-package records (OSV MAL-, or a GitHub advisory filed as
	// embedded malicious code) are kept and flagged: a version an attacker
	// published is the most urgent finding a lockfile can have.
	malicious := models.MaliciousAdvisory(rec.ID, rec.Summary, rec.Aliases, rec.DatabaseSpecific.CWEIDs)
	severity := ""
	if len(rec.Severity) > 0 {
		severity = rec.Severity[0].Score
	}
	var refs []string
	for _, r := range rec.References {
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}
	// An advisory can list the same package in several affected entries, one
	// per release line (vitest GHSA-9crc-q9x8-hgqq has four). They are merged
	// into one record per package: the index keeps one row per (package, id).
	var out []NPMAdvisory
	byPkg := map[string]int{}
	for _, aff := range rec.Affected {
		if !strings.EqualFold(aff.Package.Ecosystem, "npm") || aff.Package.Name == "" {
			continue
		}
		var intervals []NPMInterval
		for _, rng := range aff.Ranges {
			if strings.EqualFold(rng.Type, "GIT") {
				continue
			}
			cur := NPMInterval{}
			open := false
			for _, ev := range rng.Events {
				if ev.Introduced != "" {
					cur = NPMInterval{Introduced: ev.Introduced}
					open = true
				}
				if ev.Fixed != "" {
					cur.Fixed = ev.Fixed
					intervals = append(intervals, cur)
					open = false
				}
				if ev.LastAffected != "" {
					cur.LastAffected = ev.LastAffected
					intervals = append(intervals, cur)
					open = false
				}
			}
			if open {
				if below, ok := strings.CutPrefix(aff.DatabaseSpecific.LastKnown, "< "); ok {
					cur.Below = below
				}
				intervals = append(intervals, cur)
			}
		}
		// A version is affected when a range covers it or the list names it.
		// The list can be huge, so only versions no range covers are kept.
		versions := aff.Versions
		if len(intervals) > 0 {
			versions = nil
			ranges := NPMAdvisory{Ranges: append([]NPMInterval(nil), intervals...)}
			for _, v := range aff.Versions {
				if !ranges.affects(v) {
					versions = append(versions, v)
				}
			}
		}
		if i, seen := byPkg[aff.Package.Name]; seen {
			out[i].Ranges = append(out[i].Ranges, intervals...)
			out[i].Versions = append(out[i].Versions, versions...)
			continue
		}
		byPkg[aff.Package.Name] = len(out)
		out = append(out, NPMAdvisory{
			Package:    aff.Package.Name,
			ID:         rec.ID,
			Aliases:    rec.Aliases,
			Summary:    rec.Summary,
			Severity:   severity,
			Published:  rec.Published,
			References: refs,
			Ranges:     intervals,
			Versions:   versions,
			Malicious:  malicious,
		})
	}
	for i := range out {
		closeOpenRanges(out[i].Ranges)
	}
	return out
}

// closeOpenRanges keeps the Below bound only where the same advisory gives the
// next release line its own range. nuxt GHSA-vjh5-4x84-xrqp says 3.x is
// affected with no fix ("< 4.0.0") and 4.x is fixed in 4.6.2; read as open, the
// 3.x range would report 4.6.2 and every later version too. Elsewhere the bound
// may only be the newest release when the advisory was written, so the range
// stays open.
func closeOpenRanges(ranges []NPMInterval) {
	for i, iv := range ranges {
		if iv.Below == "" {
			continue
		}
		next := false
		for j, other := range ranges {
			if j != i && other.Introduced != "" && other.Introduced != "0" &&
				semver.CompareStr(other.Introduced, iv.Below) >= 0 {
				next = true
			}
		}
		if !next {
			ranges[i].Below = ""
		}
	}
}

// --- Store: write ---

// UpsertOSVNPMAdvisories writes advisories into the offline match index in a
// single transaction and returns the row count written.
func (s *Store) UpsertOSVNPMAdvisories(advs []NPMAdvisory) (int, error) {
	if len(advs) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	insAdv, err := tx.Prepare(`INSERT INTO osv_npm(package, advisory_id, payload) VALUES(?,?,?)
ON CONFLICT(package, advisory_id) DO UPDATE SET payload=excluded.payload`)
	if err != nil {
		return 0, err
	}
	defer insAdv.Close()
	insAlias, err := tx.Prepare(`INSERT OR IGNORE INTO osv_npm_alias(alias, package, advisory_id) VALUES(?,?,?)`)
	if err != nil {
		return 0, err
	}
	defer insAlias.Close()

	n := 0
	for _, a := range advs {
		payload, err := json.Marshal(a)
		if err != nil {
			continue
		}
		if _, err := insAdv.Exec(a.Package, a.ID, string(payload)); err != nil {
			return n, err
		}
		n++
		if a.compact {
			continue
		}
		ids := append([]string{a.ID}, a.Aliases...)
		for _, id := range ids {
			if id != "" {
				_, _ = insAlias.Exec(id, a.Package, a.ID)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return n, err
	}
	return n, nil
}

// ResetOSVNPM clears the offline advisory index (called before a fresh import).
//
// It also clears osv_cache, the per-version match cache that is consulted
// before the index: cached answers were computed from an older index (or an
// older OSV API answer) and would otherwise outlive it.
func (s *Store) ResetOSVNPM() error {
	for _, table := range []string{"osv_npm", "osv_npm_alias", "osv_cache"} {
		if _, err := s.db.Exec(`DELETE FROM ` + table); err != nil {
			return err
		}
	}
	return nil
}

// --- Store: read / match ---

// HasOSVNPM reports whether the offline npm advisory index is populated.
func (s *Store) HasOSVNPM() bool {
	var n int
	if err := s.db.QueryRow(`SELECT 1 FROM osv_npm LIMIT 1`).Scan(&n); err != nil {
		return false
	}
	return true
}

// HasOSVCache reports whether the curated OSV match cache holds any rows. It is
// the other offline match source besides the osv_npm range index, so an empty
// osv_npm index does not mean offline matching is impossible.
func (s *Store) HasOSVCache() bool {
	var n int
	if err := s.db.QueryRow(`SELECT 1 FROM osv_cache LIMIT 1`).Scan(&n); err != nil {
		return false
	}
	return true
}

// MatchNPM returns OSV advisories affecting name@version from the offline index.
// The bool is true when the index was consulted (so an empty result is an
// authoritative "no advisories", not "unknown").
func (s *Store) MatchNPM(name, version string) ([]models.CveMatch, bool) {
	if !s.HasOSVNPM() {
		return nil, false
	}
	seen := map[string]int{}
	var out []models.CveMatch
	for _, adv := range s.npmAdvisories(name) {
		if !adv.affects(version) {
			continue
		}
		m := adv.toCveMatch()
		key := m.CVEID
		if key == "" {
			key = m.OSVID
		}
		if i, dup := seen[key]; dup {
			remediation.MergeAdvisories(&out[i], m, name, version)
			continue
		}
		seen[key] = len(out)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AdvisoryID() < out[j].AdvisoryID() })
	return out, true
}

// npmAdvisories returns every indexed advisory for a package.
func (s *Store) npmAdvisories(name string) []NPMAdvisory {
	rows, err := s.db.Query(`SELECT payload FROM osv_npm WHERE package=?`, name)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []NPMAdvisory
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			continue
		}
		var adv NPMAdvisory
		if err := json.Unmarshal([]byte(payload), &adv); err != nil {
			continue
		}
		out = append(out, adv)
	}
	return out
}

// PackageCatalog answers questions about any version of one package from the
// offline index. It implements remediation.Catalog.
type PackageCatalog struct {
	advisories []NPMAdvisory
	affecting  map[string]int
}

// Catalog returns the package's catalog, or nil when there is no index or it
// holds nothing on the package, so that "not checked" is not read as "clean".
func (s *Store) Catalog(name string) *PackageCatalog {
	if !s.HasOSVNPM() {
		return nil
	}
	advs := s.npmAdvisories(name)
	if len(advs) == 0 {
		return nil
	}
	return &PackageCatalog{advisories: advs, affecting: map[string]int{}}
}

// FixedVersions lists the fixed versions named by any advisory.
func (c *PackageCatalog) FixedVersions() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range c.advisories {
		for _, v := range a.fixes() {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// Affecting counts the advisories that affect version, one per CVE.
func (c *PackageCatalog) Affecting(version string) int {
	if n, ok := c.affecting[version]; ok {
		return n
	}
	ids := map[string]bool{}
	for _, a := range c.advisories {
		if a.affects(version) {
			ids[a.toCveMatch().CVEID] = true
		}
	}
	c.affecting[version] = len(ids)
	return len(ids)
}

// OSVNPMPackagesForAlias returns npm package names affected by an advisory id
// (CVE/GHSA/OSV), with a representative fixed version, for offline cve lookups.
func (s *Store) OSVNPMPackagesForAlias(ids ...string) []models.AffectedPackage {
	seen := map[string]bool{}
	var out []models.AffectedPackage
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		// Compact (bundle) malware records have no alias rows, so also match
		// the advisory id itself.
		rows, err := s.db.Query(`
SELECT n.payload FROM osv_npm_alias a
JOIN osv_npm n ON n.package = a.package AND n.advisory_id = a.advisory_id
WHERE a.alias = ?
UNION
SELECT payload FROM osv_npm WHERE advisory_id = ?`, id, id)
		if err != nil {
			continue
		}
		for rows.Next() {
			var payload string
			if err := rows.Scan(&payload); err != nil {
				continue
			}
			var adv NPMAdvisory
			if err := json.Unmarshal([]byte(payload), &adv); err != nil {
				continue
			}
			if seen[adv.Package] {
				continue
			}
			seen[adv.Package] = true
			out = append(out, models.AffectedPackage{
				Name:          adv.Package,
				Ecosystem:     "npm",
				FixedVersion:  adv.firstFixed(),
				FixedVersions: adv.fixes(),
			})
		}
		rows.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// --- advisory evaluation ---

var numericPrefix = regexp.MustCompile(`^\d+(\.\d+){0,2}`)

// bound makes a range bound comparable: one that is not semver ("0.6.0rc1")
// is read as its numeric part.
func bound(v string) string {
	if _, ok := semver.Parse(v); ok || v == "" {
		return v
	}
	if p := numericPrefix.FindString(v); p != "" {
		return p
	}
	return v
}

func (a NPMAdvisory) affects(version string) bool {
	if _, ok := semver.Parse(version); !ok {
		return false
	}
	for _, v := range a.Versions {
		if v == version || semver.CompareStr(v, version) == 0 {
			return true
		}
	}
	for _, iv := range a.Ranges {
		// "0" means before any version, so it covers 0.0.0 prereleases such
		// as react's 0.0.0-experimental builds.
		lo, fixed := bound(iv.Introduced), bound(iv.Fixed)
		if lo != "" && lo != "0" {
			if semver.CompareStr(version, lo) < 0 {
				continue
			}
			// A "fix" below the introduced version is a data error; OSV reads
			// the events in version order, so nothing after lo is fixed.
			if fixed != "" && semver.CompareStr(fixed, lo) < 0 {
				fixed = ""
			}
		}
		if fixed != "" && semver.CompareStr(version, fixed) >= 0 {
			continue
		}
		if iv.Below != "" && semver.CompareStr(version, bound(iv.Below)) >= 0 {
			continue
		}
		if last := bound(iv.LastAffected); last != "" && semver.CompareStr(version, last) > 0 {
			continue
		}
		return true
	}
	return false
}

func (a NPMAdvisory) fixes() []string {
	var out []string
	for _, iv := range a.Ranges {
		if iv.Fixed != "" {
			out = append(out, iv.Fixed)
		}
	}
	return out
}

func (a NPMAdvisory) firstFixed() string {
	for _, iv := range a.Ranges {
		if iv.Fixed != "" {
			return iv.Fixed
		}
	}
	return ""
}

// Compact drops the fields a malware record does not need to be matched and
// explained (summary, severity, dates, links); toCveMatch rebuilds a generic
// summary and an osv.dev link. It keeps the daily bundle small.
func (a *NPMAdvisory) Compact() {
	a.Summary, a.Severity, a.Published, a.References = "", "", "", nil
	a.compact = true
}

func (a NPMAdvisory) toCveMatch() models.CveMatch {
	if a.Summary == "" && a.Malicious {
		a.Summary = "Malicious code in " + a.Package
	}
	if len(a.References) == 0 {
		a.References = []string{"https://osv.dev/vulnerability/" + a.ID}
	}
	cve := ""
	if cvePattern.MatchString(a.ID) {
		cve = a.ID
	} else {
		for _, al := range a.Aliases {
			if cvePattern.MatchString(al) {
				cve = al
				break
			}
		}
	}
	ghsa := ""
	if strings.HasPrefix(a.ID, "GHSA-") {
		ghsa = a.ID
	} else {
		for _, al := range a.Aliases {
			if strings.HasPrefix(al, "GHSA-") {
				ghsa = al
				break
			}
		}
	}
	var fixed []string
	for _, iv := range a.Ranges {
		if iv.Fixed != "" {
			fixed = append(fixed, iv.Fixed)
		}
	}
	var published time.Time
	if a.Published != "" {
		published, _ = time.Parse(time.RFC3339, a.Published)
	}
	id := cve
	if id == "" {
		id = a.ID
	}
	return models.CveMatch{
		CVEID:         id,
		OSVID:         a.ID,
		GHSAID:        ghsa,
		Aliases:       a.Aliases,
		Summary:       a.Summary,
		Severity:      a.Severity,
		Published:     published,
		FixedVersions: fixed,
		References:    a.References,
		Malicious:     a.Malicious,
		AffectedPackages: []models.AffectedPackage{
			{Name: a.Package, Ecosystem: "npm", FixedVersion: firstNonEmptyStr(fixed), FixedVersions: fixed},
		},
	}
}

func firstNonEmptyStr(vals []string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
