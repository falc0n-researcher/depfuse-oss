package bundle

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
)

// DefaultURL is where the scheduled workflow publishes the bundle.
const DefaultURL = "https://github.com/falc0n-researcher/depfuse-oss/releases/download/intel-bundle/" + FileName

const (
	maxAge        = 24 * time.Hour  // a bundle older than this is replaced
	checkInterval = 6 * time.Hour   // how often to ask whether a newer one exists
	maxBundleSize = 256 << 20       // refuse anything larger
	fetchTimeout  = 2 * time.Minute // whole download
)

// URL is the bundle location: DEPFUSE_BUNDLE_URL (an https URL or a local
// file path, for mirrors and tests) or DefaultURL.
func URL() string {
	if v := strings.TrimSpace(os.Getenv("DEPFUSE_BUNDLE_URL")); v != "" {
		return v
	}
	return DefaultURL
}

// Status says what EnsureFresh did.
type Status string

const (
	StatusCurrent   Status = "current"   // installed bundle is fresh
	StatusUpdated   Status = "updated"   // a new bundle was installed
	StatusCollected Status = "collected" // a `depfuse collect` database: left alone
	StatusStale     Status = "stale"     // update failed; the old database is used
)

// EnsureFresh makes dbPath hold a current daily bundle. A database built by
// `depfuse collect` is never replaced. On a failed download an existing usable
// database is kept (StatusStale, with the error); with no database at all the
// error is returned.
func EnsureFresh(ctx context.Context, dbPath string, now time.Time) (Status, error) {
	cur, err := inspect(dbPath)
	if err != nil {
		return "", err
	}
	if cur.source == intel.SourceCollect || cur.legacyCollect {
		return StatusCollected, nil
	}
	if cur.exists && cur.source == intel.SourceBundle {
		// A build date in the future would keep a bundle current forever.
		if age := now.Sub(cur.builtAt); age > -time.Hour && age < maxAge || now.Sub(cur.checkedAt) < checkInterval {
			return StatusCurrent, nil
		}
	}

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	url := URL()
	wantSHA, err := fetchSHA(ctx, url)
	if err == nil && cur.exists && cur.source == intel.SourceBundle && wantSHA == cur.sha {
		// Upstream has not published a newer bundle yet.
		return StatusCurrent, markChecked(dbPath, now)
	}
	if err == nil {
		err = install(ctx, url, wantSHA, dbPath, cur.exists, now)
	}
	if err != nil {
		if cur.usable {
			return StatusStale, err
		}
		return "", fmt.Errorf("download intel bundle from %s: %w", url, err)
	}
	return StatusUpdated, nil
}

type dbState struct {
	exists, usable, legacyCollect bool
	source, sha                   string
	builtAt, checkedAt            time.Time
}

func inspect(dbPath string) (dbState, error) {
	var st dbState
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return st, nil
	}
	store, err := intel.Open(dbPath)
	if err != nil {
		return st, err
	}
	defer store.Close()
	st.exists = true
	st.source = store.DBSource()
	st.builtAt, _ = store.BundleBuiltAt()
	st.sha, st.checkedAt = store.BundleState()
	st.usable = store.HasOSVNPM()
	// A database from an older `depfuse collect` predates the source stamp.
	// It is the user's (with token-only feeds), so it is never overwritten.
	if st.source == "" && st.usable && !store.IsWeaponizedOnly() {
		if _, err := store.CollectedAt(); err == nil {
			st.legacyCollect = true
		}
	}
	return st, nil
}

func markChecked(dbPath string, now time.Time) error {
	store, err := intel.Open(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	return store.SetBundleState("", now)
}

func install(ctx context.Context, url, wantSHA, dbPath string, hadOld bool, now time.Time) error {
	gz, err := get(ctx, url, maxBundleSize)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(gz)
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, wantSHA)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	tmp := dbPath + ".download"
	_ = os.Remove(tmp)
	if err := os.MkdirAll(dirOf(dbPath), 0o755); err != nil {
		return err
	}
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(zr, 4*maxBundleSize))
	zr.Close()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}

	store, err := intel.Open(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	ok := store.DBSource() == intel.SourceBundle && store.HasOSVNPM()
	if ok && hadOld {
		err = store.AdoptLocalState(dbPath)
	}
	if ok && err == nil {
		err = store.SetBundleState(wantSHA, now)
	}
	cerr := store.Close()
	if err == nil {
		err = cerr
	}
	if err == nil && !ok {
		err = fmt.Errorf("downloaded file is not a Depfuse intel bundle")
	}
	if err != nil {
		removeDB(tmp)
		return err
	}
	removeSidecars(tmp)
	removeSidecars(dbPath)
	return os.Rename(tmp, dbPath)
}

func fetchSHA(ctx context.Context, url string) (string, error) {
	b, err := get(ctx, url+".sha256", 4096)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return "", fmt.Errorf("malformed %s.sha256", FileName)
	}
	return strings.ToLower(fields[0]), nil
}

// get reads an https URL or, for mirrors and tests, a local path or file:// URL.
func get(ctx context.Context, url string, limit int64) ([]byte, error) {
	if path, ok := localPath(url); ok {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readCapped(f, limit)
	}
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("refusing %s: the bundle must come over https", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpsOnly.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: http %d", url, resp.StatusCode)
	}
	return readCapped(resp.Body, limit)
}

// httpsOnly refuses a redirect that leaves https.
var httpsOnly = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to %s", req.URL.Scheme)
	}
	if len(via) >= 10 {
		return fmt.Errorf("too many redirects")
	}
	return nil
}}

func readCapped(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

func localPath(url string) (string, bool) {
	if strings.HasPrefix(url, "file://") {
		return strings.TrimPrefix(url, "file://"), true
	}
	if filepath.IsAbs(url) {
		return url, true
	}
	return "", false
}

func dirOf(p string) string { return filepath.Dir(p) }

func removeSidecars(p string) {
	_ = os.Remove(p + "-wal")
	_ = os.Remove(p + "-shm")
}

func removeDB(p string) {
	_ = os.Remove(p)
	removeSidecars(p)
}
