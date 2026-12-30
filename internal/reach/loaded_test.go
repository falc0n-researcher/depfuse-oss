package reach

import (
	"sort"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func comp(name string, declared bool, dependents ...string) models.Component {
	return models.Component{Name: name, Version: "1.0.0", Manifest: "package.json", DependentsKnown: true, DeclaredByApp: declared, Dependents: dependents}
}

func notLoaded(t *testing.T, a *Analyzer, comps []models.Component) []string {
	t.Helper()
	loaded, ok := a.LoadedSet(comps)
	require.True(t, ok)
	var out []string
	for _, c := range comps {
		if !loaded[c.Manifest][c.Name] {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

func TestUnusedDeclaredPackageAndItsTreeAreNotLoaded(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/index.js": `const express = require("express");`,
		"package.json": `{"name":"app","dependencies":{"express":"4.0.0","request":"2.88.0"}}`,
	})
	comps := []models.Component{
		comp("express", true),
		comp("qs", false, "express", "request"),
		comp("request", true),
		comp("tough-cookie", false, "request"),
	}
	require.Equal(t, []string{"request", "tough-cookie"}, notLoaded(t, a, comps),
		"qs is loaded through express even though request is unused")
}

func TestUsedThroughConfigScriptsAndShorthands(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/index.js":             `export const x = 1;`,
		"package.json":             `{"name":"app","scripts":{"build":"tsc -p ."},"eslintConfig":{"plugins":["react"]},"devDependencies":{"typescript":"5"}}`,
		".babelrc":                 `{"presets":["@babel/env"]}`,
		"postcss.config.js":        `module.exports = { plugins: { tailwindcss: {}, autoprefixer: {} } };`,
		"test/a.test.js":           "/** @jest-environment jsdom */",
		".github/workflows/ci.yml": "run: npx semantic-release",
		"Dockerfile":               "RUN npx prisma generate",
	})
	tsc := comp("typescript", true)
	tsc.Bins = []string{"tsc", "tsserver"}
	prisma := comp("prisma", true)
	prisma.Bins = []string{"prisma"}
	comps := []models.Component{
		tsc, prisma,
		comp("eslint-plugin-react", true),
		comp("@babel/preset-env", true),
		comp("tailwindcss", true),
		comp("autoprefixer", true),
		comp("jest-environment-jsdom", true),
		comp("semantic-release", true),
		comp("karma-chrome-launcher", true),
		comp("left-pad", true),
	}
	require.Equal(t, []string{"left-pad"}, notLoaded(t, a, comps))
}

func TestDependencySectionsOfPackageJSONDoNotCountAsUse(t *testing.T) {
	a := analyzer(t, map[string]string{
		"package.json": `{"name":"left-pad-app","dependencies":{"left-pad":"1.0.0"},"overrides":{"left-pad":"1.3.0"}}`,
	})
	require.Equal(t, []string{"left-pad"}, notLoaded(t, a, []models.Component{comp("left-pad", true)}))
}

func TestInstallScriptsOrphansAndUnknownGraphsStayLoaded(t *testing.T) {
	a := analyzer(t, map[string]string{"src/index.js": `1`})
	native := comp("bcrypt", true)
	native.InstallScript = true
	orphan := comp("stray", false)
	yarn := comp("lodash", true)
	yarn.DependentsKnown = false
	comps := []models.Component{native, comp("node-addon-api", false, "bcrypt"), orphan, yarn}
	require.Empty(t, notLoaded(t, a, comps))
}

func TestUnreadableFileBlocksTheClaim(t *testing.T) {
	a := analyzer(t, map[string]string{"src/index.js": `1`})
	a.Index.Failed["src/gone.js"] = "deleted"
	_, ok := a.LoadedSet([]models.Component{comp("left-pad", true)})
	require.False(t, ok)
}

func TestPackageWords(t *testing.T) {
	require.Subset(t, packageWords("eslint-plugin-react"), []string{"eslint-plugin-react", "plugin-react", "react"})
	require.Subset(t, packageWords("@babel/preset-env"), []string{"@babel/preset-env", "@babel/env", "env", "preset-env"})
	require.Subset(t, packageWords("@typescript-eslint/eslint-plugin"), []string{"@typescript-eslint"})
	require.Subset(t, packageWords("jest-environment-jsdom"), []string{"jsdom"})
	require.Equal(t, []string{"lodash"}, packageWords("lodash"))
}

func TestAddTokens(t *testing.T) {
	set := map[string]bool{}
	addTokens(set, `run node_modules/.bin/tsc; extends: "plugin:react/recommended"; import "@fontsource/inter/400.css"; vite.config.ts`)
	for _, w := range []string{"tsc", "react", "@fontsource/inter", "vite", "vite.config"} {
		require.True(t, set[w], w)
	}
}

func TestNotLoadedReason(t *testing.T) {
	byName := map[string][]models.Component{"request": {comp("request", true)}}
	r := NotLoadedReason(comp("tough-cookie", false, "request"), byName)
	require.Contains(t, r, "installed only for request")
	r = NotLoadedReason(comp("request", true), byName)
	require.Contains(t, r, "no file imports it")
}
