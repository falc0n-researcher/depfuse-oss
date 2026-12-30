// Package bundle builds and fetches the daily intel bundle: a small,
// tokenless intel.db (npm advisories including malware records, CISA KEV, and
// EPSS for npm CVEs) that scans use by default, so a first scan needs no
// `depfuse collect`.
package bundle

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/intel/feeds"
)

// FileName is the bundle asset name; FileName+".sha256" holds its digest.
const FileName = "intel-bundle.db.gz"

// BuildInputs are the raw source files, as downloaded.
type BuildInputs struct {
	OSVNPMZip []byte // https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
	CISAKEV   []byte // feeds.CISAKEVURL
	EPSSGzip  []byte // https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
	// Exploit availability, metadata only: which CVEs have a public
	// Nuclei template or Metasploit module. Optional; when given, an empty
	// parse refuses the bundle.
	NucleiIndex []byte // feeds.NucleiIndexURL (MIT)
	Metasploit  []byte // feeds.MetasploitURL (BSD-3-Clause)
	BuiltAt     time.Time
}

// Manifest describes a built bundle.
type Manifest struct {
	BuiltAt     string            `json:"builtAt"`
	SHA256      string            `json:"sha256"`
	Bytes       int64             `json:"bytes"`
	Advisories  int               `json:"advisories"`
	Malicious   int               `json:"malicious"`
	KEV         int               `json:"kev"`
	EPSS        int               `json:"epss"`
	Nuclei      int               `json:"nuclei,omitempty"`
	Metasploit  int               `json:"metasploit,omitempty"`
	SourceSHA   map[string]string `json:"sourceSha256"`
	SourceLinks map[string]string `json:"sources"`
}

// Build writes outDir/FileName, its .sha256 and manifest.json from the inputs.
func Build(in BuildInputs, outDir string) (Manifest, error) {
	m := Manifest{SourceSHA: map[string]string{}, SourceLinks: map[string]string{
		"OSV_NPM":  "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
		"CISA_KEV": feeds.CISAKEVURL,
		"EPSS":     "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	}}
	if in.BuiltAt.IsZero() {
		in.BuiltAt = time.Now().UTC()
	}
	m.BuiltAt = in.BuiltAt.UTC().Format(time.RFC3339)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return m, err
	}
	work, err := os.MkdirTemp("", "depfuse-bundle-")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(work)
	dbPath := filepath.Join(work, "intel.db")

	store, err := intel.Open(dbPath)
	if err != nil {
		return m, err
	}
	closed := false
	defer func() {
		if !closed {
			store.Close()
		}
	}()
	if err := store.EnsureFeeds(); err != nil {
		return m, err
	}

	// npm advisories, malware records included.
	advs, err := intel.ParseOSVNPMZip(in.OSVNPMZip)
	if err != nil {
		return m, fmt.Errorf("OSV npm export: %w", err)
	}
	for i := range advs {
		if advs[i].Malicious {
			advs[i].Compact() // keep the bundle small
			m.Malicious++
		}
	}
	if m.Advisories, err = store.UpsertOSVNPMAdvisories(advs); err != nil {
		return m, err
	}
	m.SourceSHA["OSV_NPM"] = digest(in.OSVNPMZip)
	osvRun, err := store.StartBundleRun("OSV_NPM")
	if err != nil {
		return m, err
	}
	if err := store.FinishBundleRun(osvRun, m.Advisories, m.SourceSHA["OSV_NPM"]); err != nil {
		return m, err
	}

	// Exploit signals, only for CVEs an npm advisory names.
	npmCVEs := intel.NPMAdvisoryCVEs(advs)
	kevRun, err := store.StartBundleRun("CISA_KEV")
	if err != nil {
		return m, err
	}
	kev, err := feeds.ParseCISAKEV(in.CISAKEV, kevRun)
	if err != nil {
		return m, err
	}
	kev = keep(kev, npmCVEs)
	if m.KEV, err = store.UpsertNormalizedRecords(kev); err != nil {
		return m, err
	}
	m.SourceSHA["CISA_KEV"] = digest(in.CISAKEV)
	if err := store.FinishBundleRun(kevRun, m.KEV, m.SourceSHA["CISA_KEV"]); err != nil {
		return m, err
	}

	gz, err := gzip.NewReader(bytes.NewReader(in.EPSSGzip))
	if err != nil {
		return m, fmt.Errorf("EPSS: %w", err)
	}
	epssRun, err := store.StartBundleRun("EPSS")
	if err != nil {
		gz.Close()
		return m, err
	}
	epss, err := feeds.ParseEPSS(gz, epssRun)
	gz.Close()
	if err != nil {
		return m, err
	}
	epss = keep(epss, npmCVEs)
	if m.EPSS, err = store.UpsertNormalizedRecords(epss); err != nil {
		return m, err
	}
	m.SourceSHA["EPSS"] = digest(in.EPSSGzip)
	if err := store.FinishBundleRun(epssRun, m.EPSS, m.SourceSHA["EPSS"]); err != nil {
		return m, err
	}

	for _, src := range []struct {
		feed  string
		data  []byte
		link  string
		count *int
		parse func([]byte, string) ([]intel.NormalizedRecord, error)
	}{
		{"NUCLEI", in.NucleiIndex, feeds.NucleiIndexURL, &m.Nuclei, feeds.ParseNucleiIndex},
		{"METASPLOIT", in.Metasploit, feeds.MetasploitURL, &m.Metasploit, feeds.ParseMetasploit},
	} {
		if src.data == nil {
			continue
		}
		run, err := store.StartBundleRun(src.feed)
		if err != nil {
			return m, err
		}
		recs, err := src.parse(src.data, run)
		if err != nil {
			return m, fmt.Errorf("%s: %w", src.feed, err)
		}
		if len(recs) == 0 {
			return m, fmt.Errorf("refusing to ship a partial bundle: %s parsed to nothing", src.feed)
		}
		recs = keep(recs, npmCVEs)
		if *src.count, err = store.UpsertNormalizedRecords(recs); err != nil {
			return m, err
		}
		m.SourceLinks[src.feed] = src.link
		m.SourceSHA[src.feed] = digest(src.data)
		if err := store.FinishBundleRun(run, *src.count, m.SourceSHA[src.feed]); err != nil {
			return m, err
		}
	}

	if m.Advisories == 0 || m.Malicious == 0 || m.KEV == 0 || m.EPSS == 0 {
		return m, fmt.Errorf("refusing to ship a partial bundle: %d advisories, %d malicious, %d KEV, %d EPSS",
			m.Advisories, m.Malicious, m.KEV, m.EPSS)
	}
	if err := store.FinalizeBundle(in.BuiltAt); err != nil {
		return m, err
	}
	if err := store.Close(); err != nil {
		return m, err
	}
	closed = true

	out := filepath.Join(outDir, FileName)
	if err := gzipFile(dbPath, out); err != nil {
		return m, err
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return m, err
	}
	m.SHA256, m.Bytes = digest(data), int64(len(data))
	if err := os.WriteFile(out+".sha256", []byte(m.SHA256+"  "+FileName+"\n"), 0o644); err != nil {
		return m, err
	}
	mj, _ := json.MarshalIndent(m, "", "  ")
	return m, os.WriteFile(filepath.Join(outDir, "manifest.json"), append(mj, '\n'), 0o644)
}

func keep(recs []intel.NormalizedRecord, cves map[string]bool) []intel.NormalizedRecord {
	out := recs[:0]
	for _, r := range recs {
		if cves[r.CanonicalID] {
			out = append(out, r)
		}
	}
	return out
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	if _, err := io.Copy(zw, in); err != nil {
		f.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
