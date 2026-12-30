package scan_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// wronglyHidden are cases that call the vulnerable function and are still
// SUPPRESSED: the error that matters most. Each needs a reason in
// testdata/precision/README.md.
var wronglyHidden = map[string]bool{
	"express-computed":     true, // res[action]() with a computed name
	"require-concatenated": true, // require(name), name built from parts
}

// keptOpen are cases that never call it and are not SUPPRESSED: extra work
// for the reader, not a missed vulnerability.
var keptOpen = map[string]bool{
	"no-comment-only":  true, // a comment holds require('lodash')
	"no-dead-function": true, // call graph inside the app is not followed
	"no-dev-script":    true, // a script under scripts/ does call it
	"no-own-method":    true, // .template() on an object of the app's own
}

var caseFile = regexp.MustCompile(`(?m)^-- (.+) --\n`)

// TestGoldenPrecision scans each labelled app in testdata/precision and
// compares the verdict with what the app does when it runs. The labels are
// checked by scripts/check-precision-labels.mjs.
func TestGoldenPrecision(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "testdata", "precision")
	cases, err := filepath.Glob(filepath.Join(dir, "cases", "*.txtar"))
	require.NoError(t, err)
	require.NotEmpty(t, cases)

	var called, hidden, idle, open int
	for _, file := range cases {
		name := strings.TrimSuffix(filepath.Base(file), ".txtar")
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		meta, root := writeCase(t, string(raw))
		store := storeFromOSV(t, filepath.Join(dir, "osv")) // a run closes its store
		result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
			Path: root, Offline: true, Format: "json", Quiet: true, SkipEmit: true,
		})
		require.NoError(t, err, name)

		cve := strings.Fields(meta["vulnerable"])[0]
		var found *models.Finding
		for _, list := range [][]models.Finding{result.Findings, result.Suppressed} {
			for i := range list {
				if list[i].CveMatch.CVEID == cve {
					found = &list[i]
				}
			}
		}
		require.NotNil(t, found, "%s: %s not reported at all", name, cve)
		suppressed := found.Verdict == models.VerdictSuppressed
		if meta["called"] == "yes" {
			called++
			if suppressed {
				hidden++
			}
			if suppressed != wronglyHidden[name] {
				t.Errorf("%s calls the vulnerable function; verdict %s, in wronglyHidden: %v\n  %s", name, found.Verdict, wronglyHidden[name], found.VerdictReason)
			}
			continue
		}
		idle++
		if !suppressed {
			open++
		}
		if suppressed == keptOpen[name] {
			t.Errorf("%s never calls the vulnerable function; verdict %s, in keptOpen: %v\n  %s", name, found.Verdict, keptOpen[name], found.VerdictReason)
		}
	}
	t.Logf("%d cases call the vulnerable function: %d wrongly hidden. %d do not: %d kept open.", called, hidden, idle, open)
}

// writeCase writes one case as an npm project and returns its header fields.
func writeCase(t *testing.T, text string) (map[string]string, string) {
	t.Helper()
	marks := caseFile.FindAllStringSubmatchIndex(text, -1)
	require.NotEmpty(t, marks)
	meta := map[string]string{}
	for _, line := range strings.Split(text[:marks[0][0]], "\n") {
		if k, v, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(line, "#") {
			meta[k] = v
		}
	}
	root := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	manifest := map[string]any{}
	for i, m := range marks {
		end := len(text)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		name, body := text[m[2]:m[3]], text[m[1]:end]
		if name == "package.json" {
			require.NoError(t, json.Unmarshal([]byte(body), &manifest))
			continue
		}
		write(name, body)
	}

	// "as=name@version" is an alias; "a@1>b@2" means a depends on b.
	packages := map[string]any{}
	add := func(field, specs string, dev bool) {
		declared := map[string]string{}
		for _, spec := range strings.Fields(specs) {
			var parent map[string]any
			for _, s := range strings.Split(spec, ">") {
				as, real, alias := strings.Cut(s, "=")
				if !alias {
					real = as
				}
				at := strings.LastIndex(real, "@")
				name, version := real[:at], real[at+1:]
				entry, want := map[string]any{"version": version}, version
				if alias {
					entry["name"], want = name, "npm:"+real
				} else {
					as = name
				}
				if dev {
					entry["dev"] = true
				}
				packages["node_modules/"+as] = entry
				if parent == nil {
					declared[as] = want
				} else {
					parent["dependencies"] = map[string]string{as: want}
				}
				parent = entry
			}
		}
		manifest[field] = declared
	}
	add("dependencies", meta["deps"], false)
	add("devDependencies", meta["dev"], true)
	manifest["name"], manifest["version"] = "app", "1.0.0"
	packages[""] = manifest
	for name, v := range map[string]any{
		"package.json":      manifest,
		"package-lock.json": map[string]any{"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": packages},
	} {
		body, err := json.MarshalIndent(v, "", "  ")
		require.NoError(t, err)
		write(name, string(body))
	}
	return meta, root
}

// storeFromOSV builds an offline advisory index from a folder of OSV records.
func storeFromOSV(t *testing.T, dir string) *intel.Store {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	recs, err := filepath.Glob(filepath.Join(dir, "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, recs)
	for _, p := range recs {
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		w, err := zw.Create(filepath.Base(p))
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	advs, err := intel.ParseOSVNPMZip(buf.Bytes())
	require.NoError(t, err)
	store, err := intel.Open(filepath.Join(t.TempDir(), "intel.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	_, err = store.UpsertOSVNPMAdvisories(advs)
	require.NoError(t, err)
	return store
}
