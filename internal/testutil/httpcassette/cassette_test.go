package httpcassette

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecordThenReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json.gz")
	upstream := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream++
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	// Point a non-loopback URL at the test server so the cassette engages.
	next := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(srv.URL) }}
	get := func(rt http.RoundTripper) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, "http://api.example.test/v1/x", nil)
		return rt.RoundTrip(req)
	}

	rec := &Cassette{path: path, record: true, next: next, entries: map[string]cassetteEntry{}}
	resp, err := get(rec)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	require.JSONEq(t, `{"ok":true}`, string(body))
	require.NoError(t, rec.save())

	rep := &Cassette{path: path, next: next, entries: map[string]cassetteEntry{}}
	require.NoError(t, rep.load())
	resp, err = get(rep)
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	require.JSONEq(t, `{"ok":true}`, string(body))
	require.Equal(t, 1, upstream, "replay must not reach upstream")

	req, _ := http.NewRequest(http.MethodGet, "http://api.example.test/v1/other", nil)
	_, err = rep.RoundTrip(req)
	require.ErrorContains(t, err, "cassette miss")
}

func TestLoopbackPassesThrough(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "live")
	}))
	defer srv.Close()
	c := &Cassette{next: http.DefaultTransport, entries: map[string]cassetteEntry{}}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.RoundTrip(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	require.Equal(t, "live", string(body))
}

func TestTrimNPMPackument(t *testing.T) {
	full := `{"name":"react","description":"d","license":"MIT","homepage":"h",
	  "dist-tags":{"latest":"2.0.0"},"readme":"huge",
	  "versions":{"1.0.0":{"dist":{"tarball":"x"}},"2.0.0":{"scripts":{"postinstall":"x"},"dist":{}}}}`
	u, _ := url.Parse("https://registry.npmjs.org/react")
	var got map[string]any
	require.NoError(t, json.Unmarshal(trimNPMPackument(u, []byte(full)), &got))
	require.NotContains(t, got, "readme")
	require.Equal(t, "MIT", got["license"])
	versions := got["versions"].(map[string]any)
	require.Empty(t, versions["1.0.0"])
	require.Equal(t, map[string]any{"scripts": map[string]any{"postinstall": "x"}}, versions["2.0.0"])

	manifest, _ := url.Parse("https://registry.npmjs.org/react/2.0.0")
	require.Equal(t, full, string(trimNPMPackument(manifest, []byte(full))))
}
