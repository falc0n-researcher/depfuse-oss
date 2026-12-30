package reach

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

const plainViteConfig = "import { defineConfig } from 'vite'\nimport react from '@vitejs/plugin-react'\n// host: true would expose it\nexport default defineConfig({ plugins: [react()], server: { port: 3001, proxy: { '/api': 'http://localhost:8000' } } })\n"

func viteCopy(version string, dependents ...string) models.Component {
	return models.Component{Name: "vite", Version: version, DependentsKnown: true, Dependents: dependents}
}

func TestViteExposure(t *testing.T) {
	pkg := func(dev string) string {
		return `{"scripts": {"dev": "` + dev + `",` + "\n" + `"preview": "vite preview"}}`
	}
	met, not, unk := models.ConditionMet, models.ConditionNotMet, models.ConditionUnknown
	cases := []struct {
		name  string
		files map[string]string // relative to the repository; the project is repo/apps/web
		want  models.ConditionStatus
		where string
	}{
		{"plain", map[string]string{"apps/web/package.json": pkg("vite"), "apps/web/vite.config.ts": plainViteConfig}, not, ""},
		{"no config", map[string]string{"apps/web/package.json": pkg("vite")}, not, ""},
		{"script flag", map[string]string{"apps/web/package.json": "{\n\"scripts\": {\n\"dev\": \"vite --host\"}}"}, met, "package.json:3"},
		{"script address", map[string]string{"apps/web/package.json": pkg("vite --host 0.0.0.0")}, met, "package.json:1"},
		{"script loopback", map[string]string{"apps/web/package.json": pkg("vite --host 127.0.0.1")}, not, ""},
		{"loopback prefix is not loopback", map[string]string{"apps/web/package.json": pkg("vite --host localhost.example.com")}, met, "package.json:1"},
		{"preview flag", map[string]string{"apps/web/package.json": "{\"scripts\": {\n\"dev\": \"vite\",\n\"preview\": \"vite preview --host\"}}"}, not, ""},
		{"script variable", map[string]string{"apps/web/package.json": pkg("vite $VITE_ARGS")}, unk, "package.json:1"},
		{"other config file", map[string]string{"apps/web/package.json": pkg("vite --config build/dev.ts")}, unk, "package.json:1"},
		{"config true", map[string]string{"apps/web/vite.config.ts": "export default {\n server: {\n  host: true } }"}, met, "vite.config.ts:3"},
		{"config address", map[string]string{"apps/web/vite.config.js": "export default { server: { host: '0.0.0.0' } }"}, met, "vite.config.js:1"},
		{"config loopback", map[string]string{"apps/web/vite.config.js": "export default { server: { host: 'localhost' } }"}, not, ""},
		{"config env", map[string]string{"apps/web/vite.config.js": "export default { server: { host: process.env.HOST } }"}, unk, "vite.config.js:1"},
		{"config env elsewhere", map[string]string{"apps/web/vite.config.js": "const h = process.env.DEV_HOST\nexport default { server: { port: 1 } }"}, unk, "vite.config.js:1"},
		{"config spread", map[string]string{"apps/web/vite.config.js": "export default { ...shared }"}, unk, "vite.config.js"},
		{"config import", map[string]string{"apps/web/vite.config.js": "import base from './base'\nexport default base"}, unk, "vite.config.js"},
		{"config server variable", map[string]string{"apps/web/vite.config.js": "const server = f()\nexport default { server }"}, unk, "vite.config.js"},
		{"allowedHosts", map[string]string{"apps/web/vite.config.js": "export default { server: { allowedHosts: ['x.example.com'] } }"}, unk, "vite.config.js:1"},
		{"preview host", map[string]string{"apps/web/vite.config.js": "export default { preview: { host: true } }"}, unk, "vite.config.js:1"},
		{"started from code", map[string]string{"apps/web/server.js": "import { createServer } from 'vite'\nawait createServer({ server: { middlewareMode: true } })"}, unk, "server.js:1"},
		{"script above the project", map[string]string{"apps/web/package.json": pkg("vite"), "apps/start.sh": "cd web\nexec uvicorn main:app --host 0.0.0.0\nexec npm run dev -- --port 1 --host\n"}, met, "../start.sh:3"},
		{"continued line", map[string]string{"apps/start.sh": "cd web\nnpm run dev -- \\\n  --port 1 \\\n  --host\n"}, met, "../start.sh:2"},
		{"flag in a variable", map[string]string{"apps/start.sh": "cd web\nARGS=\"--host\"\nnpm run dev -- $ARGS\n"}, unk, "../start.sh:2"},
		{"dockerfile", map[string]string{"apps/web/Dockerfile": "FROM node\nCMD [\"npm\", \"run\", \"dev\", \"--\", \"--host\", \"0.0.0.0\"]\n"}, met, "Dockerfile:2"},
		{"another project's script", map[string]string{"apps/web/package.json": pkg("vite"), "apps/admin/package.json": pkg("vite --host")}, not, ""},
		{"another server", map[string]string{"apps/web/package.json": pkg("vite"), "README.md": "In apps/web run npm run dev.\nuvicorn app --host 0.0.0.0\n"}, not, ""},
		{"docker hostname", map[string]string{"apps/web/Makefile": "run:\n\tnpm ci && docker run --hostname web x\n"}, not, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			root := filepath.Join(repo, "apps", "web")
			if err := os.MkdirAll(root, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, body := range tc.files {
				p := filepath.Join(repo, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			e := scanViteExposure(root, "")
			got := (&models.AdvisoryCondition{File: e.file, Line: e.line}).Where()
			if e.status != tc.want || got != tc.where {
				t.Fatalf("got %s at %q (%s), want %s at %q", e.status, got, e.detail, tc.want, tc.where)
			}
		})
	}
}

func TestConditionCheck(t *testing.T) {
	data, err := DefaultConditions()
	if err != nil {
		t.Fatal(err)
	}
	cc := &ConditionChecker{Data: data, Root: t.TempDir()}
	kev := models.CveMatch{CVEID: "CVE-2026-140097"}
	for _, tc := range []struct {
		name string
		c    models.Component
		m    models.CveMatch
		want models.ConditionStatus // "" = no condition
	}{
		{"direct", viteCopy("7.3.1", "vitest", "@vitejs/plugin-react"), kev, models.ConditionNotMet},
		{"by GHSA alias", viteCopy("7.3.1"), models.CveMatch{OSVID: "GHSA-p9ff-h696-f583"}, models.ConditionNotMet},
		{"old default", viteCopy("2.1.0"), kev, models.ConditionUnknown},
		{"framework starts vite", viteCopy("7.3.1", "astro"), kev, models.ConditionUnknown},
		{"dependents unknown", models.Component{Name: "vite", Version: "7.3.1"}, kev, models.ConditionUnknown},
		// The advisory says localhost-only dev servers are affected too.
		{"unconditional vite advisory", viteCopy("7.3.1"), models.CveMatch{CVEID: "CVE-2025-24010"}, ""},
		{"also hits the preview server", viteCopy("7.3.1"), models.CveMatch{CVEID: "CVE-2025-58752"}, ""},
		{"one of its conditions is enough", viteCopy("7.3.1"), models.CveMatch{CVEID: "CVE-2026-112947"}, ""},
		{"other package", models.Component{Name: "vite-plus", Version: "1.0.0"}, kev, ""},
	} {
		got := cc.Check(tc.c, tc.m)
		if (got == nil) != (tc.want == "") || got != nil && got.Status != tc.want {
			t.Errorf("%s: got %+v, want %q", tc.name, got, tc.want)
		}
	}
}
