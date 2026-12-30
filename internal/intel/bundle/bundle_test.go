package bundle

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/history"
	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/stretchr/testify/require"
)

func testInputs(t *testing.T, built time.Time) BuildInputs {
	t.Helper()
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for name, body := range map[string]string{
		"GHSA-35jh-r3h4-6jhm.json": `{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash",
		  "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		"MAL-2026-11524.json": `{"id":"MAL-2026-11524","summary":"Malicious code in keyv (npm)","references":[{"url":"https://example.test/a"},{"url":"https://example.test/b"}],
		  "affected":[{"package":{"ecosystem":"npm","name":"keyv"},"versions":["6.0.0"]}]}`,
	} {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())

	var eb bytes.Buffer
	gw := gzip.NewWriter(&eb)
	_, _ = gw.Write([]byte("#model_version:v1\ncve,epss,percentile\nCVE-2021-23337,0.42,0.97\nCVE-1999-0001,0.5,0.9\n"))
	require.NoError(t, gw.Close())

	return BuildInputs{
		OSVNPMZip: zb.Bytes(),
		CISAKEV:   []byte(`{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-2021-23337","vulnerabilityName":"lodash injection","dateAdded":"2026-01-02"},{"cveID":"CVE-2020-0001","dateAdded":"2026-01-02"}]}`),
		EPSSGzip:  eb.Bytes(),
		NucleiIndex: []byte(`{"ID":"CVE-2021-23337","Info":{"Name":"lodash template injection"},"file_path":"http/cves/2021/CVE-2021-23337.yaml"}
{"ID":"CVE-2020-0001","Info":{"Name":"not npm"},"file_path":"http/cves/2020/CVE-2020-0001.yaml"}
`),
		Metasploit: []byte(`{"exploit_x/y":{"name":"Y","fullname":"exploit/x/y","path":"/modules/exploits/x/y.rb","type":"exploit","references":["CVE-2020-0001"]}}`),
		BuiltAt:    built,
	}
}

func build(t *testing.T, built time.Time) (dir string, m Manifest) {
	t.Helper()
	dir = t.TempDir()
	m, err := Build(testInputs(t, built), dir)
	require.NoError(t, err)
	return dir, m
}

func TestBuildKeepsOnlyNPMRelevantSignals(t *testing.T) {
	_, m := build(t, time.Now())
	require.Equal(t, 2, m.Advisories)
	require.Equal(t, 1, m.Malicious)
	require.Equal(t, 1, m.KEV, "only the KEV entry an npm advisory names")
	require.Equal(t, 1, m.EPSS, "only the EPSS score an npm advisory names")
	require.Equal(t, 1, m.Nuclei, "only the Nuclei template for an npm CVE")
	require.Equal(t, 0, m.Metasploit, "the module is for a CVE no npm advisory names")
	require.Contains(t, m.SourceLinks, "NUCLEI")
	require.Len(t, m.SHA256, 64)
}

func TestFirstRunInstallsBundle(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir, m := build(t, now.Add(-time.Hour))
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(dir, FileName))
	db := filepath.Join(t.TempDir(), "home", "intel.db")

	status, err := EnsureFresh(context.Background(), db, now)
	require.NoError(t, err)
	require.Equal(t, StatusUpdated, status)

	s, err := intel.Open(db)
	require.NoError(t, err)
	defer s.Close()
	require.Equal(t, intel.SourceBundle, s.DBSource())
	require.True(t, s.HasMalwareRecords())
	sha, _ := s.BundleState()
	require.Equal(t, m.SHA256, sha)
	mm, ok := s.MatchNPM("keyv", "6.0.0")
	require.True(t, ok)
	require.Len(t, mm, 1)
	require.True(t, mm[0].Malicious)
	require.Equal(t, "Malicious code in keyv", mm[0].Summary, "compact record gets a generic summary back")
	require.Equal(t, []string{"https://osv.dev/vulnerability/MAL-2026-11524"}, mm[0].References)
	// Compact malware records have no alias rows; a lookup by their id still works.
	require.Len(t, s.OSVNPMPackagesForAlias("MAL-2026-11524"), 1)
	require.Len(t, s.OSVNPMPackagesForAlias("CVE-2021-23337"), 1)
}

func TestFreshBundleNeedsNoNetwork(t *testing.T) {
	now := time.Now().UTC()
	dir, _ := build(t, now)
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(dir, FileName))
	db := filepath.Join(t.TempDir(), "intel.db")
	_, err := EnsureFresh(context.Background(), db, now)
	require.NoError(t, err)

	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(t.TempDir(), "missing.db.gz"))
	status, err := EnsureFresh(context.Background(), db, now.Add(time.Hour))
	require.NoError(t, err)
	require.Equal(t, StatusCurrent, status)
}

func TestCollectDatabaseIsNeverReplaced(t *testing.T) {
	dir, _ := build(t, time.Now())
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(dir, FileName))
	db := filepath.Join(t.TempDir(), "intel.db")
	s, err := intel.Open(db)
	require.NoError(t, err)
	require.NoError(t, s.SetCollectedMeta())
	require.NoError(t, s.Close())
	before, _ := os.ReadFile(db)

	status, err := EnsureFresh(context.Background(), db, time.Now().Add(72*time.Hour))
	require.NoError(t, err)
	require.Equal(t, StatusCollected, status)
	after, _ := os.ReadFile(db)
	require.Equal(t, before, after)
}

func TestStaleBundleUpdatesAndKeepsHistory(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	oldDir, _ := build(t, now.Add(-48*time.Hour))
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(oldDir, FileName))
	db := filepath.Join(t.TempDir(), "intel.db")
	_, err := EnsureFresh(context.Background(), db, now.Add(-47*time.Hour))
	require.NoError(t, err)

	s, err := intel.Open(db)
	require.NoError(t, err)
	hs := &history.Store{Intel: s}
	require.NoError(t, hs.Save("input-1", "v1", now.Add(-24*time.Hour), nil))
	require.NoError(t, s.Close())

	// Same bundle still upstream: only marked as checked, no reinstall.
	status, err := EnsureFresh(context.Background(), db, now)
	require.NoError(t, err)
	require.Equal(t, StatusCurrent, status)

	newDir, newM := build(t, now.Add(-time.Hour))
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(newDir, FileName))
	status, err = EnsureFresh(context.Background(), db, now.Add(7*time.Hour))
	require.NoError(t, err)
	require.Equal(t, StatusUpdated, status)

	s, err = intel.Open(db)
	require.NoError(t, err)
	defer s.Close()
	sha, _ := s.BundleState()
	require.Equal(t, newM.SHA256, sha)
	_, _, err = (&history.Store{Intel: s}).LoadPrevious("input-1")
	require.NoError(t, err, "scan history survives the swap")
}

func TestBadChecksumKeepsInstalledBundle(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir, _ := build(t, now.Add(-48*time.Hour))
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(dir, FileName))
	db := filepath.Join(t.TempDir(), "intel.db")
	_, err := EnsureFresh(context.Background(), db, now.Add(-47*time.Hour))
	require.NoError(t, err)

	bad, _ := build(t, now)
	require.NoError(t, os.WriteFile(filepath.Join(bad, FileName+".sha256"), []byte(string(bytes.Repeat([]byte("0"), 64))+"  x\n"), 0o644))
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(bad, FileName))
	status, err := EnsureFresh(context.Background(), db, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "checksum mismatch")
	require.Equal(t, StatusStale, status)
	s, err := intel.Open(db)
	require.NoError(t, err)
	defer s.Close()
	require.True(t, s.HasOSVNPM())
}

func TestNoBundleNoDatabaseIsAnError(t *testing.T) {
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(t.TempDir(), "missing.db.gz"))
	_, err := EnsureFresh(context.Background(), filepath.Join(t.TempDir(), "intel.db"), time.Now())
	require.Error(t, err)
}

func TestEmptyExploitSourceRefusesBundle(t *testing.T) {
	in := testInputs(t, time.Now())
	in.NucleiIndex = []byte("\n")
	_, err := Build(in, t.TempDir())
	require.ErrorContains(t, err, "NUCLEI parsed to nothing")
}
