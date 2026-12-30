package reach

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	return root
}

func analyzer(t *testing.T, files map[string]string) *Analyzer {
	t.Helper()
	idx, err := Build(writeProject(t, files))
	require.NoError(t, err)
	syms, err := DefaultSymbols()
	require.NoError(t, err)
	return &Analyzer{Index: idx, Symbols: syms}
}

var (
	lodashTemplate = models.CveMatch{CVEID: "CVE-2021-23337", OSVID: "GHSA-35jh-r3h4-6jhm"}
	lodashDirect   = models.Component{Name: "lodash", Version: "4.17.20", Direct: true, Path: []string{"lodash"}, DependentsKnown: true}
)

func TestDefaultSymbolsLoad(t *testing.T) {
	s, err := DefaultSymbols()
	require.NoError(t, err)
	require.NotEmpty(t, s.Version)
	require.Len(t, s.Hash(), 64)
	require.NotNil(t, s.Lookup("lodash", "cve-2021-23337"))
	require.Nil(t, s.Lookup("jquery", "CVE-2021-23337"), "lookup is per package")
}

func TestReachableWithCallPath(t *testing.T) {
	a := analyzer(t, map[string]string{
		"package.json":      `{}`,
		"app/report.js":     "const _ = require('lodash');\n\nfunction render(tpl, data) {\n  return _.template(tpl)(data);\n}\nmodule.exports = render;\n",
		"node_modules/x.js": "require('lodash').template('x')", // never indexed
	})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, models.TierFunction, r.Tier)
	require.Contains(t, r.Reason, "app/report.js:4")
	require.Len(t, r.CallPaths, 1, "%+v", r.CallPaths)
	steps := r.CallPaths[0].Steps
	require.Equal(t, "import lodash", steps[0].Symbol)
	require.Equal(t, 1, steps[0].Line)
	require.Equal(t, "app/report.js", steps[1].File)
	require.Equal(t, 4, steps[1].Line)
	require.Equal(t, "return _.template(tpl)(data);", steps[1].Code)
	require.Equal(t, "lodash@4.17.20 lodash.template (vulnerable)", steps[2].Symbol)
}

func TestCallInInitializerIsAUse(t *testing.T) {
	a := analyzer(t, map[string]string{"r.js": "const _ = require('lodash');\nconst render = _.template(s);\nrender({});\n"})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, 2, r.CallPaths[0].Steps[1].Line)
	require.Equal(t, "lodash.template", r.CallPaths[0].Steps[1].Symbol)
}

func TestESMNamedAndDeepImports(t *testing.T) {
	a := analyzer(t, map[string]string{"src/a.ts": "import { template as t } from 'lodash';\nexport const f = (s: string) => t(s);\n"})
	require.Equal(t, models.ReachReachable, a.Assess(lodashDirect, lodashTemplate).Status)

	a = analyzer(t, map[string]string{"src/a.mjs": "import template from 'lodash/template';\n"})
	require.Equal(t, models.ReachReachable, a.Assess(lodashDirect, lodashTemplate).Status)
}

func TestNotReachedWhenOtherSymbolsUsed(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "import _ from 'lodash';\nexport const m = _.merge({}, {});\n"})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachNotReached, r.Status)
	require.Equal(t, models.TierFunction, r.Tier)
	require.Contains(t, r.Reason, "never references")
	require.False(t, r.Status.IsReachable())
}

func TestNotReachedWhenNeverImported(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "console.log('hi')\n"})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachNotReached, r.Status)
	require.Contains(t, r.Reason, "never imported")
}

func TestEscapedBindingIsPotentiallyReachable(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "const _ = require('lodash');\nhelpers.use(_);\n"})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "passed around")
}

func TestDynamicAccessIsPotentiallyReachable(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "const _ = require('lodash');\n_[fn]('x');\n"})
	require.Equal(t, models.ReachPotentiallyReachable, a.Assess(lodashDirect, lodashTemplate).Status)
}

func TestOtherDependentsKeepItPotentiallyReachable(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "console.log(1)\n"})
	comp := lodashDirect
	comp.Dependents = []string{"some-lib"}
	r := a.Assess(comp, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "also a dependency of some-lib")

	comp.Dependents, comp.DependentsKnown = nil, false
	require.Equal(t, models.ReachPotentiallyReachable, a.Assess(comp, lodashTemplate).Status)
}

func TestParseFailureMentioningPackageIsPotentiallyReachable(t *testing.T) {
	a := analyzer(t, map[string]string{
		"ok.js":  "console.log(1)\n",
		"bad.js": "const x = require('lodash'); x.template(\n",
	})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "bad.js")
	require.Equal(t, 1, a.Meta().FilesFailed)
}

func TestNoCuratedDataIsNeverSuppressed(t *testing.T) {
	a := analyzer(t, map[string]string{"index.js": "console.log(1)\n"})
	r := a.Assess(lodashDirect, models.CveMatch{CVEID: "CVE-2099-0001"})
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Equal(t, models.TierLoaded, r.Tier)
	require.Contains(t, r.Reason, "No curated vulnerable-symbol data")
}

func TestNoSourceIsUnknownTier(t *testing.T) {
	a := analyzer(t, map[string]string{"package.json": "{}"})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Equal(t, models.TierUnknown, r.Tier)
}

func TestJQueryGlobalAndMethodTriggers(t *testing.T) {
	jq := models.Component{Name: "jquery", Version: "3.2.1", Direct: true, DependentsKnown: true}
	xss := models.CveMatch{CVEID: "CVE-2020-11022", OSVID: "GHSA-gxr4-xjj5-5px2"}
	a := analyzer(t, map[string]string{"public/app.js": "var el = $('#x');\nel.html(userInput);\n"})
	r := a.Assess(jq, xss)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Contains(t, r.CallPaths[0].Steps[0].Symbol, "global jquery")

	extend := models.CveMatch{CVEID: "CVE-2019-11358", OSVID: "GHSA-6c3j-c64m-qhgq"}
	a = analyzer(t, map[string]string{"app.js": "import $ from 'jquery';\n$('#a').text('x');\n"})
	require.Equal(t, models.ReachNotReached, a.Assess(jq, extend).Status)
	a = analyzer(t, map[string]string{"app.js": "import $ from 'jquery';\n$.extend(true, {}, input);\n"})
	require.Equal(t, models.ReachReachable, a.Assess(jq, extend).Status)
}

func TestExpressRedirectMethodOnAnyReceiver(t *testing.T) {
	ex := models.Component{Name: "express", Version: "4.17.1", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2024-43796", OSVID: "GHSA-qw6h-vgh9-j6wx"}
	a := analyzer(t, map[string]string{
		"server.js":       "const express = require('express');\nconst app = express();\napp.use(require('./routes'));\n",
		"routes/index.js": "module.exports = (req, res) => {\n  res.redirect(req.query.next);\n};\n",
	})
	r := a.Assess(ex, cve)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "routes/index.js", r.CallPaths[0].Steps[0].File)
}

func TestNextMiddlewareFileTrigger(t *testing.T) {
	next := models.Component{Name: "next", Version: "15.1.0", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2025-29927", OSVID: "GHSA-f82v-jwr5-mffw"}
	a := analyzer(t, map[string]string{"pages/index.tsx": "export default () => null\n"})
	require.Equal(t, models.ReachNotReached, a.Assess(next, cve).Status)
	a = analyzer(t, map[string]string{"pages/index.tsx": "export default () => null\n", "src/middleware.ts": "export function middleware() {}\n"})
	r := a.Assess(next, cve)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "src/middleware.ts", r.CallPaths[0].Steps[0].File)
}

// A Next.js app in a subfolder (an Electron renderer, a monorepo app) still has
// middleware; it must not be suppressed.
func TestNextMiddlewareInSubfolder(t *testing.T) {
	next := models.Component{Name: "next", Version: "15.1.0", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2025-29927", OSVID: "GHSA-f82v-jwr5-mffw"}
	for _, file := range []string{"renderer/middleware.ts", "apps/web/src/middleware.ts"} {
		a := analyzer(t, map[string]string{"renderer/pages/index.tsx": "export default () => null\n", file: "export function middleware() {}\n"})
		r := a.Assess(next, cve)
		require.Equal(t, models.ReachReachable, r.Status, file)
		require.Equal(t, file, r.CallPaths[0].Steps[0].File)
	}
}

func TestBuildOutputAndDeclarationsIgnored(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/index.ts":      "export const x = 1;\n",
		"dist/bundle.js":    "require('lodash').template('x')\n",
		"types/lodash.d.ts": "declare const template: any;\n",
	})
	require.Equal(t, 1, a.Index.FilesParsed)
	// Build output is not parsed as app code, but a file there that names
	// the package keeps the finding open: committed build scripts live in
	// build/ too.
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "dist/bundle.js")

	a = analyzer(t, map[string]string{
		"src/index.ts":      "export const x = 1;\n",
		"dist/bundle.js":    "console.log(1)\n",
		"types/lodash.d.ts": "declare const template: any;\n",
	})
	require.Equal(t, models.ReachNotReached, a.Assess(lodashDirect, lodashTemplate).Status)
}

// A type-only import is erased, but it shows the package is part of the
// app: it may be loaded another way (worldmonitor loads @clerk/clerk-js from
// Clerk's CDN at the package.json version). Not ruled out.
func TestTypeOnlyImportKeepsFindingOpen(t *testing.T) {
	clerk := models.Component{Name: "@clerk/clerk-js", Version: "6.13.0", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2025-63700", OSVID: "GHSA-3mm3-wfpv-q85g"}
	src := map[string]string{"src/a.ts": "export const a = 1;\n"}
	require.Equal(t, models.ReachNotReached, analyzer(t, src).Assess(clerk, cve).Status)
	for _, code := range []string{
		"import type { Clerk } from '@clerk/clerk-js';\nexport let c: Clerk;\n",
		"const v = deps['@clerk/clerk-js'];\nexport default v;\n",
	} {
		r := analyzer(t, map[string]string{"src/a.ts": src["src/a.ts"], "src/clerk.ts": code}).Assess(clerk, cve)
		require.Equal(t, models.ReachPotentiallyReachable, r.Status, code)
		require.Contains(t, r.Reason, "src/clerk.ts")
	}
}

// A committed build script under build/ is not parsed, but its require of
// the package keeps the finding open (echarts: build/dev-fast.js).
func TestBuildScriptMentionKeepsFindingOpen(t *testing.T) {
	esb := models.Component{Name: "esbuild", Version: "0.8.39", Direct: true, DependentsKnown: true, Scope: "dev"}
	cve := models.CveMatch{OSVID: "GHSA-67mh-4wv8-2f99"}
	r := analyzer(t, map[string]string{
		"src/index.ts":      "export const x = 1;\n",
		"build/dev-fast.js": "const {build} = require('esbuild');\n",
	}).Assess(esb, cve)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "build/dev-fast.js")
}

func TestLoadSymbolsValidation(t *testing.T) {
	_, err := LoadSymbols([]byte("version: x\nadvisories:\n  - id: A\n    package: p\n    title: t\n    source: s\n    triggers:\n      - export: a\n        method: b\n"))
	require.ErrorContains(t, err, "exactly one")
	_, err = LoadSymbols([]byte("version: x\nadvisories:\n  - id: A\n    package: p\n    title: t\n    source: s\n    triggers:\n      - module: q/x\n"))
	require.ErrorContains(t, err, "must be under package")
	_, err = LoadSymbols([]byte("version: x\nadvisories:\n  - id: A\n    package: p\n    bogus: 1\n"))
	require.Error(t, err)
}

func TestNestedCopyIgnoresAppImports(t *testing.T) {
	a := analyzer(t, map[string]string{"r.js": "const _ = require('lodash');\n_.template('x');\n"})
	nested := models.Component{
		Name: "lodash", Version: "2.4.2", InstallPath: "node_modules/sanitize-html/node_modules/lodash",
		Dependents: []string{"sanitize-html"}, DependentsKnown: true,
	}
	r := a.Assess(nested, lodashTemplate)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "nested copy")
	require.Contains(t, r.Reason, "loaded only by sanitize-html")
	require.Empty(t, r.CallPaths, "the app's _.template call binds to the top-level copy, not this one")

	orphan := nested
	orphan.Dependents = nil
	require.Equal(t, models.ReachNotReached, a.Assess(orphan, lodashTemplate).Status)
	require.Equal(t, models.ReachPotentiallyReachable, a.Assess(orphan, models.CveMatch{CVEID: "CVE-2099-1"}).Status)

	top := lodashDirect
	top.InstallPath = "node_modules/lodash"
	require.Equal(t, models.ReachReachable, a.Assess(top, lodashTemplate).Status)
}

func TestNestedLockfileProjectIsSeparate(t *testing.T) {
	root := writeProject(t, map[string]string{
		"package.json":               `{}`,
		"package-lock.json":          `{}`,
		"server.js":                  "console.log('server')\n",
		"frontend/package.json":      `{}`,
		"frontend/package-lock.json": `{}`,
		"frontend/src/app.js":        "import _ from 'lodash';\n_.template('x');\n",
		"packages/ws/package.json":   `{}`,
	})
	idx, err := Build(root)
	require.NoError(t, err)
	syms, _ := DefaultSymbols()
	a := &Analyzer{Index: idx, Symbols: syms}

	rootComp := lodashDirect
	rootComp.Manifest = filepath.Join(root, "package.json")
	r := a.Assess(rootComp, lodashTemplate)
	require.Equal(t, models.ReachNotReached, r.Status, "frontend/ imports resolve to frontend's own node_modules")

	feComp := lodashDirect
	feComp.Manifest = filepath.Join(root, "frontend", "package.json")
	r = a.Assess(feComp, lodashTemplate)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "frontend/src/app.js", r.CallPaths[0].Steps[1].File)

	require.Equal(t, "", idx.ProjectFor(filepath.Join(root, "packages", "ws", "package.json")), "workspaces without a lockfile share the root project")
}

func TestProductionCallSiteRankedBeforeTests(t *testing.T) {
	a := analyzer(t, map[string]string{
		"a/test/t.test.js": "const _ = require('lodash');\n_.template('x');\n",
		"src/r.js":         "const _ = require('lodash');\n\n_.template('y');\n",
	})
	r := a.Assess(lodashDirect, lodashTemplate)
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "src/r.js", r.CallPaths[0].Steps[1].File)
	require.Len(t, r.CallPaths, 2, "test call sites are still listed")
}

func TestSafeCallersFromAdvisory(t *testing.T) {
	jws := models.Component{Name: "jws", Version: "3.2.2", Direct: true, InstallPath: "node_modules/jws",
		Dependents: []string{"jsonwebtoken"}, DependentsKnown: true}
	createVerify := models.CveMatch{OSVID: "GHSA-869p-cjfg-cm3x"}
	a := analyzer(t, map[string]string{"auth.js": "import jws from 'jws';\njws.verify(token, secret);\n"})
	r := a.Assess(jws, createVerify)
	require.Equal(t, models.ReachNotReached, r.Status, "jws.verify and jsonwebtoken are stated unaffected: %s", r.Reason)

	jws.Dependents = []string{"jsonwebtoken", "other-lib"}
	require.Equal(t, models.ReachPotentiallyReachable, a.Assess(jws, createVerify).Status)

	a = analyzer(t, map[string]string{"auth.js": "const jws = require('jws');\njws.createVerify({});\n"})
	jws.Dependents = []string{"jsonwebtoken"}
	require.Equal(t, models.ReachReachable, a.Assess(jws, createVerify).Status)

	_, err := LoadSymbols([]byte("version: x\nadvisories:\n  - id: A\n    package: p\n    title: t\n    source: s\n    safeCallers: [q]\n    triggers: [{always: true}]\n"))
	require.ErrorContains(t, err, "note")
}

// A package run only as a command is never imported; an npm script that runs
// it must count as use.
func TestScriptRunsPackageCommand(t *testing.T) {
	vitest := models.Component{Name: "vitest", Version: "2.1.8", Direct: true, DependentsKnown: true, Scope: "dev"}
	cve := models.CveMatch{CVEID: "CVE-2025-24964", OSVID: "GHSA-9crc-q9x8-hgqq"}
	src := map[string]string{"src/sum.ts": "export const sum = (a: number, b: number) => a + b;\n"}
	require.Equal(t, models.ReachNotReached, analyzer(t, src).Assess(vitest, cve).Status)

	for _, cmd := range []string{"vitest run", "npx vitest --ui", "tsc && node_modules/.bin/vitest"} {
		files := map[string]string{"src/sum.ts": src["src/sum.ts"], "package.json": "{\n  \"name\": \"x\",\n  \"scripts\": {\n    \"test\": \"" + cmd + "\"\n  }\n}\n"}
		r := analyzer(t, files).Assess(vitest, cve)
		require.Equal(t, models.ReachReachable, r.Status, cmd)
		require.Equal(t, "package.json", r.CallPaths[0].Steps[0].File)
		require.Equal(t, 4, r.CallPaths[0].Steps[0].Line)
		require.Contains(t, r.Reason, `npm script "test"`)
	}

	// A word that merely contains the name is not a run.
	files := map[string]string{"src/sum.ts": src["src/sum.ts"], "package.json": `{"scripts": {"x": "vitest-coverage-report"}}`}
	require.Equal(t, models.ReachNotReached, analyzer(t, files).Assess(vitest, cve).Status)
}

// An entry that does not curate a package's commands (js-yaml ships a
// js-yaml CLI) must not rule out a script that runs a command of that name.
func TestUncuratedCommandKeepsFindingOpen(t *testing.T) {
	yaml := models.Component{Name: "js-yaml", Version: "4.1.0", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2026-84375", OSVID: "GHSA-2883-xcg3-v3hh"}
	files := map[string]string{
		"src/a.ts":     "export const a = 1;\n",
		"package.json": `{"scripts": {"lint:yaml": "js-yaml config.yml"}}`,
	}
	r := analyzer(t, files).Assess(yaml, cve)
	require.Equal(t, models.ReachPotentiallyReachable, r.Status)
	require.Contains(t, r.Reason, "command-line code paths are not analyzed")
}

// Packages loaded by path from HTML or a workspace config are in use even
// though no code imports them.
func TestPackageLoadedByPath(t *testing.T) {
	bs := models.Component{Name: "bootstrap", Version: "3.4.1", Direct: true, DependentsKnown: true}
	cve := models.CveMatch{CVEID: "CVE-2024-6485", OSVID: "CVE-2024-6485"}
	base := map[string]string{"src/main.ts": "console.log(1);\n"}
	require.Equal(t, models.ReachNotReached, analyzer(t, base).Assess(bs, cve).Status)
	for file, text := range map[string]string{
		"index.html":   `<script src="node_modules/bootstrap/dist/js/bootstrap.min.js"></script>`,
		"angular.json": `{"projects": {"app": {"architect": {"build": {"options": {"scripts": ["node_modules/bootstrap/dist/js/bootstrap.js"]}}}}}}`,
	} {
		files := map[string]string{"src/main.ts": base["src/main.ts"], file: text}
		r := analyzer(t, files).Assess(bs, cve)
		require.Equal(t, models.ReachPotentiallyReachable, r.Status, file)
		require.Contains(t, r.Reason, file)
	}
}
