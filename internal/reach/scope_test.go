package reach

import (
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

var esbuildViaVite = models.Component{
	Name: "esbuild", Version: "0.21.5", Scope: models.ScopeDev, ScopeExact: true,
	Path: []string{"vite", "esbuild"}, Dependents: []string{"vite"}, DependentsKnown: true,
}

func TestDevDependencyUsedOnlyByBuildConfigDoesNotShip(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/main.ts":         `import { createApp } from "vue"; createApp({});`,
		"vite.config.ts":      `import { defineConfig } from "vite"; export default defineConfig({});`,
		"src/App.test.ts":     `import { describe } from "vitest";`,
		"src/Card.stories.ts": `import { fn } from "@storybook/test";`,
	})
	blockers, ok := a.ShippedDevDependency(esbuildViaVite, []string{"vite"})
	require.True(t, ok)
	require.Empty(t, blockers)
}

// A bundler ships whatever app code imports, whichever package.json section
// declares it: react kept in devDependencies still ships.
func TestDevDependencyImportedByAppCodeShips(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/main.tsx": `import React from "react"; import { render } from "react-dom";`,
	})
	scheduler := models.Component{Name: "scheduler", Version: "0.23.0", Scope: models.ScopeDev, ScopeExact: true,
		Dependents: []string{"react-dom"}, DependentsKnown: true}
	blockers, ok := a.ShippedDevDependency(scheduler, []string{"react-dom"})
	require.True(t, ok)
	require.Equal(t, []string{"src/main.tsx"}, blockers, "an ancestor imported by app code ships it")
}

func TestDevDependencyNamedInUnparsedFileShips(t *testing.T) {
	a := analyzer(t, map[string]string{
		"src/App.vue": `<script setup>import { marked } from "marked"</script>`,
	})
	marked := models.Component{Name: "marked", Version: "4.0.0", Scope: models.ScopeDev, ScopeExact: true, DependentsKnown: true}
	blockers, ok := a.ShippedDevDependency(marked, nil)
	require.True(t, ok)
	require.Equal(t, []string{"src/App.vue"}, blockers)
}

// A shipping file too large to parse is searched as text.
func TestDevDependencyInOversizedFileShips(t *testing.T) {
	big := `import x from "lodash";` + "\n" + strings.Repeat("// pad\n", MaxFileBytes/7+1)
	a := analyzer(t, map[string]string{"src/generated.ts": big})
	require.Contains(t, a.Index.Failed, "src/generated.ts")
	lodash := models.Component{Name: "lodash", Version: "4.17.20", Scope: models.ScopeDev, ScopeExact: true, DependentsKnown: true}
	blockers, ok := a.ShippedDevDependency(lodash, nil)
	require.True(t, ok)
	require.Equal(t, []string{"src/generated.ts"}, blockers)

	other := lodash
	other.Name = "semver"
	blockers, ok = a.ShippedDevDependency(other, nil)
	require.True(t, ok)
	require.Empty(t, blockers)
}

// A repository with no JavaScript source (a Go SDK using npm for
// semantic-release) has nothing to bundle.
func TestNoSourceNothingShips(t *testing.T) {
	a := analyzer(t, map[string]string{"main.go": "package main"})
	blockers, ok := a.ShippedDevDependency(esbuildViaVite, []string{"vite"})
	require.True(t, ok)
	require.Empty(t, blockers)
}

func TestAncestorsFollowDependentsUpward(t *testing.T) {
	byName := map[string][]models.Component{
		"vite":      {{Name: "vite"}},
		"vitest":    {{Name: "vitest", Dependents: nil}},
		"@vitest/x": {{Name: "@vitest/x", Dependents: []string{"vitest"}}},
		"rollup":    {{Name: "rollup", Dependents: []string{"vite", "@vitest/x"}}},
	}
	got := Ancestors(models.Component{Name: "fsevents", Dependents: []string{"rollup"}}, byName)
	require.Equal(t, []string{"@vitest/x", "rollup", "vite", "vitest"}, got)
}

func TestShipsCode(t *testing.T) {
	for f, want := range map[string]bool{
		"src/index.ts":             true,
		"next.config.js":           true, // loaded by the production server
		"vite.config.ts":           false,
		"eslint.config.mjs":        false,
		"src/a.test.tsx":           false,
		"__test__/types-test.tsx":  false,
		"src/Button.stories.tsx":   false,
		"src/setupTests.ts":        false,
		"tests/e2e/login.spec.ts":  false,
		"docusaurus.config.js":     false,
		"src/components/index.vue": true,
	} {
		require.Equal(t, want, shipsCode(f), f)
	}
}
