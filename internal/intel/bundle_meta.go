package intel

import (
	"fmt"
	"strings"
	"time"
)

// Meta keys describing where an intel.db came from.
const (
	metaSource        = "source"          // "bundle" or "collect"
	metaBundleBuiltAt = "bundle_built_at" // RFC3339, when the daily bundle was built
	SourceBundle      = "bundle"
	SourceCollect     = "collect"
)

// DBSource reports how this database was produced: SourceBundle for the
// downloaded daily bundle, SourceCollect for `depfuse collect`, "" for an
// older or embedded database that does not say.
func (s *Store) DBSource() string {
	v, _ := s.metaGet(metaSource)
	return v
}

// MarkCollected records that `depfuse collect` produced this database, so
// the bundle updater never overwrites it.
func (s *Store) MarkCollected() error { return s.metaSet(metaSource, SourceCollect) }

// BundleBuiltAt returns when the daily bundle in this database was built.
func (s *Store) BundleBuiltAt() (time.Time, bool) {
	v, err := s.metaGet(metaBundleBuiltAt)
	if err != nil || v == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, v)
	return t.UTC(), err == nil
}

// StartBundleRun opens a feed run for a bundle source and returns its id,
// which the source's artifacts must carry as FeedRunID.
func (s *Store) StartBundleRun(feed string) (string, error) {
	id := fmt.Sprintf("%s-bundle-%d", feed, time.Now().UnixNano())
	return id, s.BeginFeedRun(id, feed)
}

// FinishBundleRun closes a bundle feed run, so a bundle carries the same
// provenance stamps (FeedStamps, snapshot hash) as a collect.
func (s *Store) FinishBundleRun(id string, records int, contentSHA string) error {
	return s.FinishFeedRun(id, "success", records, records, 200, contentSHA, "")
}

// FinalizeBundle stamps a freshly built bundle and compacts it: runtime
// caches are emptied, the build time becomes the snapshot version, and the
// file is VACUUMed.
func (s *Store) FinalizeBundle(builtAt time.Time) error {
	for _, t := range []string{"osv_cache", "osv_vuln_cache", "scan_history", "package_meta"} {
		_, _ = s.db.Exec("DELETE FROM " + t) //nolint:errcheck // tables may be absent
	}
	v := builtAt.UTC().Format(time.RFC3339)
	for k, val := range map[string]string{
		metaSource: SourceBundle, metaBundleBuiltAt: v,
		"snapshot_version": v, "collected_at": v,
	} {
		if err := s.metaSet(k, val); err != nil {
			return err
		}
	}
	s.version = v
	if _, err := s.db.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	return nil
}

// AdoptLocalState copies this machine's scan history and cached npm package
// metadata from the database at oldPath into this one, so swapping in a new
// bundle does not lose them. A missing or unreadable old database is ignored.
func (s *Store) AdoptLocalState(oldPath string) error {
	if _, err := s.db.Exec(`ATTACH DATABASE ? AS old`, oldPath); err != nil {
		return nil
	}
	defer s.db.Exec(`DETACH DATABASE old`) //nolint:errcheck
	for _, stmt := range []string{
		`INSERT INTO scan_history(snapshot_version, input_hash, scanned_at, findings_json)
		 SELECT snapshot_version, input_hash, scanned_at, findings_json FROM old.scan_history`,
		`INSERT OR IGNORE INTO package_meta SELECT * FROM old.package_meta`,
	} {
		if _, err := s.db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "no such table") {
			return err
		}
	}
	return nil
}

// NPMAdvisoryCVEs returns the CVE ids named by a set of npm advisories, the
// only CVEs a bundle needs exploit signals for.
func NPMAdvisoryCVEs(advs []NPMAdvisory) map[string]bool {
	out := map[string]bool{}
	for _, a := range advs {
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			if cvePattern.MatchString(id) {
				out[id] = true
			}
		}
	}
	return out
}

// BundleState returns the installed bundle's sha256 and when the updater last
// checked for a newer one.
func (s *Store) BundleState() (sha string, checked time.Time) {
	sha, _ = s.metaGet("bundle_sha256")
	if v, err := s.metaGet("bundle_checked_at"); err == nil {
		checked, _ = time.Parse(time.RFC3339, v)
	}
	return sha, checked
}

// SetBundleState records the installed bundle's sha256 and the check time.
func (s *Store) SetBundleState(sha string, checked time.Time) error {
	if sha != "" {
		if err := s.metaSet("bundle_sha256", sha); err != nil {
			return err
		}
	}
	return s.metaSet("bundle_checked_at", checked.UTC().Format(time.RFC3339))
}

// HasMalwareRecords reports whether the offline index holds malicious-package
// records. Databases collected before the compromised tier existed do not.
func (s *Store) HasMalwareRecords() bool {
	var n int
	err := s.db.QueryRow(`SELECT 1 FROM osv_npm WHERE payload LIKE '%"mal":true%' LIMIT 1`).Scan(&n)
	return err == nil
}
