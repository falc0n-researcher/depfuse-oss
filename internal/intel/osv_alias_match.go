package intel

import (
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// PatchCveMatch fills CVE and alias fields from the vuln_aliases table.
func PatchCveMatch(s *Store, m *models.CveMatch) error {
	ids := append([]string{m.CVEID, m.OSVID, m.GHSAID}, m.Aliases...)
	aliases, canonical, err := s.lookupAliasSet(ids...)
	if err != nil {
		return err
	}
	// OSV querybatch returns bare advisory ids, and vuln_aliases only knows
	// advisories that some exploit/EPSS feed mentioned. The offline OSV npm
	// export carries the GHSA↔CVE mapping for every npm advisory; without it
	// a GHSA-only match never joins its CVE-keyed EPSS/KEV/exploit signals.
	if !strings.HasPrefix(canonical, "CVE-") {
		if extra := s.osvNPMAliasSet(ids...); len(extra) > 0 {
			aliases = append(aliases, extra...)
			if cve := PickCanonical(extra...); strings.HasPrefix(cve, "CVE-") {
				canonical = cve
				// Pull in exploit-feed aliases keyed by the CVE as well.
				if more, _, err := s.lookupAliasSet(cve); err == nil {
					aliases = append(aliases, more...)
				}
			} else if canonical == "" {
				canonical = PickCanonical(extra...)
			}
		}
	}
	if canonical == "" {
		return nil
	}
	seen := map[string]bool{}
	var merged []string
	for _, a := range append(aliases, ids...) {
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		merged = append(merged, a)
	}
	sort.Strings(merged) // stable regardless of table row order
	m.Aliases = merged
	if strings.HasPrefix(canonical, "CVE-") {
		if strings.HasPrefix(m.CVEID, "GHSA-") && m.GHSAID == "" {
			m.GHSAID = m.CVEID
		}
		if !strings.HasPrefix(m.CVEID, "CVE-") {
			m.CVEID = canonical
		}
	}
	return nil
}

func (s *Store) lookupAliasSet(ids ...string) ([]string, string, error) {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		var vulnID string
		err := s.db.QueryRow(`SELECT vulnerability_id FROM vuln_aliases WHERE alias=?`, id).Scan(&vulnID)
		if err != nil {
			continue
		}
		var canonical string
		if err := s.db.QueryRow(`SELECT canonical_id FROM vulnerabilities WHERE id=?`, vulnID).Scan(&canonical); err != nil {
			continue
		}
		rows, err := s.db.Query(`SELECT alias FROM vuln_aliases WHERE vulnerability_id=? ORDER BY alias`, vulnID)
		if err != nil {
			return nil, canonical, err
		}
		var out []string
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				rows.Close()
				return out, canonical, err
			}
			out = append(out, a)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, canonical, err
		}
		rows.Close()
		return out, canonical, nil
	}
	return nil, "", nil
}

// osvNPMAliasSet returns every id (advisory id and its aliases) recorded in
// the offline OSV npm export for the advisories any of ids names, sorted.
// It returns nil when the export is absent or knows none of the ids.
func (s *Store) osvNPMAliasSet(ids ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		rows, err := s.db.Query(`
SELECT DISTINCT b.alias FROM osv_npm_alias a
JOIN osv_npm_alias b ON b.advisory_id = a.advisory_id
WHERE a.alias = ?
ORDER BY b.alias`, id)
		if err != nil {
			return out
		}
		for rows.Next() {
			var a string
			if rows.Scan(&a) == nil && a != "" && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
		rows.Close()
	}
	sort.Strings(out)
	return out
}
