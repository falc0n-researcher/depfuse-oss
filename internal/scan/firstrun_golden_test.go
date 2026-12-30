package scan_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel/bundle"
	"github.com/falc0n-researcher/depfuse-oss/internal/resolve"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("network disabled in test: " + r.URL.Host)
}

// TestGoldenFirstRunUsesBundleOnly is the first-run gate: a clean HOME, no
// token, no collect. The scan installs the daily bundle (here a local file),
// matches every compromised version in compromised-23, and makes no HTTP
// request at all, since nothing about the project may leave the machine.
func TestGoldenFirstRunUsesBundleOnly(t *testing.T) {
	fixture := filepath.Join(repoRoot(t), "testdata", "compromised-23")

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	recs, err := filepath.Glob(filepath.Join(fixture, "osv", "*.json"))
	require.NoError(t, err)
	for _, p := range recs {
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		w, err := zw.Create(filepath.Base(p))
		require.NoError(t, err)
		_, _ = w.Write(data)
	}
	require.NoError(t, zw.Close())
	var eb bytes.Buffer
	gw := gzip.NewWriter(&eb)
	_, _ = gw.Write([]byte("cve,epss,percentile\nCVE-2021-23337,0.42,0.97\n"))
	require.NoError(t, gw.Close())
	dist := t.TempDir()
	_, err = bundle.Build(bundle.BuildInputs{
		OSVNPMZip: zb.Bytes(),
		CISAKEV:   []byte(`{"vulnerabilities":[{"cveID":"CVE-2021-23337","dateAdded":"2026-01-02"}]}`),
		EPSSGzip:  eb.Bytes(),
		BuiltAt:   time.Now().UTC(),
	}, dist)
	require.NoError(t, err)

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("DEPFUSE_INTEL_DB", "")
	t.Setenv("DEPFUSE_OFFLINE", "")
	t.Setenv("DEPFUSE_SKIP_AUTO_COLLECT", "")
	t.Setenv("DEPFUSE_BUNDLE_URL", filepath.Join(dist, bundle.FileName))

	ct := &countingTransport{}
	saved := http.DefaultTransport
	http.DefaultTransport = ct
	t.Cleanup(func() { http.DefaultTransport = saved })

	start := time.Now()
	result, _, err := (&scan.Runner{}).Run(context.Background(), scan.Options{
		Path: fixture, Format: "json", Quiet: true, SkipEmit: true, NoHistory: true,
	})
	require.NoError(t, err)
	t.Logf("first scan took %s", time.Since(start).Round(time.Millisecond))

	require.Zero(t, ct.n.Load(), "a default scan made HTTP requests")
	require.FileExists(t, filepath.Join(home, ".depfuse", "intel.db"))
	require.Equal(t, resolve.SnapshotModeDailyBundle, result.Meta.Coverage.SnapshotMode)

	compromised := map[string]bool{}
	for _, f := range result.Findings {
		if f.Classification.Signals.Malicious && f.Verdict == models.VerdictFixNow {
			compromised[f.Component.Name+"@"+f.Component.Version] = true
		}
	}
	require.Len(t, compromised, 20)
}
