// Package httpcassette records and replays HTTP exchanges so tests that seed
// intelligence from OSV and the npm registry run deterministically offline.
package httpcassette

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Env selects how seeding talks to the network in tests:
//
//	replay (default in tests) – serve recorded responses, fail on any unrecorded request
//	record                    – hit the live APIs and rewrite the cassette
//	off                       – hit the live APIs, leave the cassette alone
const Env = "DEPFUSE_CASSETTE"

// Path returns the committed cassette under repoRoot.
func Path(repoRoot string) string {
	return filepath.Join(repoRoot, "testdata", "cassettes", "seed.json.gz")
}

// RepoRoot walks up from the working directory to the directory holding go.mod.
func RepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above working directory")
		}
		dir = parent
	}
}

// Main installs the repo cassette around m.Run; use it from TestMain:
//
//	func TestMain(m *testing.M) { os.Exit(httpcassette.Main(m, nil)) }
//
// setup, if non-nil, runs after the cassette is installed (e.g. seeding).
func Main(m *testing.M, setup func(repoRoot string)) int {
	root, err := RepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	restore, err := Use(Path(root))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Keep tests away from the user's ~/.depfuse (intel.db, reports, caches).
	home, err := os.MkdirTemp("", "depfuse-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(home)
	os.Setenv("HOME", home)
	cleanup, err := UseTreeCache(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer cleanup()
	if setup != nil {
		setup(root)
	}
	code := m.Run()
	if err := restore(); err != nil {
		fmt.Fprintln(os.Stderr, "save cassette:", err)
		return 1
	}
	return code
}

type cassetteEntry struct {
	Key         string `json:"key"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body"`
}

// Cassette is an http.RoundTripper that records or replays HTTP exchanges.
// Requests are keyed by method, URL and a hash of the request body.
type Cassette struct {
	path   string
	record bool
	next   http.RoundTripper

	mu      sync.Mutex
	entries map[string]cassetteEntry
}

// Use installs the cassette at path as http.DefaultTransport according to
// DEPFUSE_CASSETTE (default replay). It returns a restore func that puts the
// previous transport back and, in record mode, writes the cassette to disk.
func Use(path string) (restore func() error, err error) {
	mode := os.Getenv(Env)
	if mode == "" {
		mode = "replay"
	}
	if mode == "off" {
		return func() error { return nil }, nil
	}
	if mode != "replay" && mode != "record" {
		return nil, fmt.Errorf("%s=%q: want replay, record or off", Env, mode)
	}

	prev := http.DefaultTransport
	c := &Cassette{
		path:    path,
		record:  mode == "record",
		next:    prev,
		entries: map[string]cassetteEntry{},
	}
	// Record mode merges into an existing cassette, so recording one package
	// never drops exchanges another package needs.
	if err := c.load(); err != nil && !(c.record && errors.Is(err, os.ErrNotExist)) {
		return nil, fmt.Errorf("load cassette (run with %s=record to create it): %w", Env, err)
	}
	http.DefaultTransport = c
	return func() error {
		http.DefaultTransport = prev
		if c.record {
			return c.save()
		}
		return nil
	}, nil
}

func cassetteKey(method, url string, body []byte) string {
	sum := sha256.Sum256(body)
	return method + " " + url + " " + hex.EncodeToString(sum[:8])
}

// RoundTrip implements http.RoundTripper.
// Loopback requests (httptest servers) always go straight through.
func (c *Cassette) RoundTrip(req *http.Request) (*http.Response, error) {
	if isLoopback(req.URL.Hostname()) {
		return c.next.RoundTrip(req)
	}
	var reqBody []byte
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		reqBody = b
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
	key := cassetteKey(req.Method, req.URL.String(), reqBody)

	if !c.record {
		c.mu.Lock()
		e, ok := c.entries[key]
		c.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("cassette miss for %s %s (re-record with %s=record)", req.Method, req.URL, Env)
		}
		return e.response(req), nil
	}

	resp, err := c.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("refusing to record transient %d for %s %s; retry recording", resp.StatusCode, req.Method, req.URL)
	}
	e := cassetteEntry{
		Method: req.Method, URL: req.URL.String(), Status: resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"), Body: string(trimNPMPackument(req.URL, body)),
	}
	c.mu.Lock()
	c.entries[key] = e
	c.mu.Unlock()
	return e.response(req), nil
}

func (e cassetteEntry) response(req *http.Request) *http.Response {
	h := http.Header{}
	if e.ContentType != "" {
		h.Set("Content-Type", e.ContentType)
	}
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", e.Status, http.StatusText(e.Status)),
		StatusCode:    e.Status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(e.Body)),
		ContentLength: int64(len(e.Body)),
		Request:       req,
	}
}

func (c *Cassette) load() error {
	f, err := os.Open(c.path)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer zr.Close()
	var list []cassetteEntry
	if err := json.NewDecoder(zr).Decode(&list); err != nil {
		return err
	}
	for _, e := range list {
		c.entries[e.Key] = e
	}
	return nil
}

func (c *Cassette) save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]string, 0, len(c.entries))
	for k := range c.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := make([]cassetteEntry, 0, len(keys))
	for _, k := range keys {
		e := c.entries[k]
		e.Key = k
		list = append(list, e)
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	enc.SetIndent("", " ")
	if err := enc.Encode(list); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(c.path, buf.Bytes(), 0o644)
}

// trimNPMPackument shrinks full npm packuments (often several MB) to the
// fields depfuse reads: package metadata, dist-tags, the set of published
// versions, and the latest version's scripts. Other responses pass through.
func trimNPMPackument(u *url.URL, body []byte) []byte {
	if u.Host != "registry.npmjs.org" {
		return body
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	scoped := strings.HasPrefix(segs[0], "@") || strings.HasPrefix(segs[0], "%40")
	if (scoped && len(segs) != 2) || (!scoped && len(segs) != 1) {
		return body // version manifest or /latest: already small
	}
	var doc struct {
		Name        string                     `json:"name"`
		Description string                     `json:"description,omitempty"`
		License     json.RawMessage            `json:"license,omitempty"`
		Homepage    string                     `json:"homepage,omitempty"`
		DistTags    map[string]string          `json:"dist-tags"`
		Versions    map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return body
	}
	latest := doc.DistTags["latest"]
	for v, raw := range doc.Versions {
		if v == latest {
			var keep struct {
				Scripts map[string]string `json:"scripts,omitempty"`
			}
			_ = json.Unmarshal(raw, &keep)
			b, _ := json.Marshal(keep)
			doc.Versions[v] = b
			continue
		}
		doc.Versions[v] = json.RawMessage(`{}`)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return body
	}
	return out
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// UseTreeCache points DEPFUSE_TREE_CACHE at a temporary directory so tests
// never read or write ~/.depfuse/deptree. Outside record mode it is filled
// from testdata/deptree with savedAt set to now, so the fixtures never
// expire; in record mode it starts empty and the registry calls that build
// the trees go into the cassette.
func UseTreeCache(root string) (func(), error) {
	if os.Getenv("DEPFUSE_TREE_CACHE") != "" {
		return func() {}, nil
	}
	dir, err := os.MkdirTemp("", "depfuse-deptree-")
	if err != nil {
		return nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	if os.Getenv("DEPFUSE_CASSETTE") != "record" {
		files, _ := filepath.Glob(filepath.Join(root, "testdata", "deptree", "*.json"))
		now := time.Now().UTC()
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				cleanup()
				return nil, err
			}
			var entry map[string]json.RawMessage
			if err := json.Unmarshal(data, &entry); err != nil {
				cleanup()
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			stamp, _ := json.Marshal(now)
			entry["savedAt"] = stamp
			out, _ := json.Marshal(entry)
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), out, 0o644); err != nil {
				cleanup()
				return nil, err
			}
		}
	}
	os.Setenv("DEPFUSE_TREE_CACHE", dir)
	return cleanup, nil
}
