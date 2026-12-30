package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/reach"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestApplyProductionScope(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	write("src/main.tsx", `import React from "react";`)
	write("vite.config.ts", `import { defineConfig } from "vite";`)
	idx, err := reach.Build(root)
	require.NoError(t, err)
	syms, err := reach.DefaultSymbols()
	require.NoError(t, err)
	a := &reach.Analyzer{Index: idx, Symbols: syms}

	dev := func(name string, dependents ...string) models.Component {
		return models.Component{Name: name, Version: "1.0.0", Scope: models.ScopeDev, ScopeExact: true, DependentsKnown: true, Dependents: dependents}
	}
	vite, esbuild, react, scheduler := dev("vite"), dev("esbuild", "vite"), dev("react"), dev("scheduler", "react")
	guessed := dev("tar")
	guessed.ScopeExact = false
	prod := models.Component{Name: "express", Version: "4.0.0", Scope: models.ScopeProd, ScopeExact: true, DependentsKnown: true}
	components := []models.Component{vite, esbuild, react, scheduler, guessed, prod}
	findings := make([]models.Finding, len(components))
	for i, c := range components {
		findings[i] = models.Finding{Component: c, Reachability: &models.Reachability{Status: models.ReachPotentiallyReachable}}
	}
	applyProductionScope(a, components, findings)

	status := map[string]models.ReachabilityStatus{}
	for _, f := range findings {
		status[f.Component.Name] = f.Reachability.Status
	}
	require.Equal(t, models.ReachNotInProduction, status["vite"], "only a build config imports it")
	require.Equal(t, models.ReachNotInProduction, status["esbuild"])
	require.Equal(t, models.ReachPotentiallyReachable, status["react"], "app code imports it, so the bundle ships it")
	require.Equal(t, models.ReachPotentiallyReachable, status["scheduler"], "loaded by react, which ships")
	require.Equal(t, models.ReachPotentiallyReachable, status["tar"], "a guessed scope never lowers a verdict")
	require.Equal(t, models.ReachPotentiallyReachable, status["express"])
}

func TestApplyNotLoaded(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "index.js"), []byte(`require("express")`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies":{"express":"4","request":"2"}}`), 0o644))
	idx, err := reach.Build(root)
	require.NoError(t, err)
	syms, err := reach.DefaultSymbols()
	require.NoError(t, err)
	a := &reach.Analyzer{Index: idx, Symbols: syms}

	mk := func(name string, declared bool, scope models.Scope, dependents ...string) models.Component {
		return models.Component{Name: name, Version: "1.0.0", Scope: scope, ScopeExact: true, DependentsKnown: true, DeclaredByApp: declared, Dependents: dependents}
	}
	components := []models.Component{
		mk("express", true, models.ScopeProd),
		mk("request", true, models.ScopeProd),
		mk("tough-cookie", false, models.ScopeDev, "request"),
	}
	findings := make([]models.Finding, len(components))
	for i, c := range components {
		findings[i] = models.Finding{Component: c, Reachability: &models.Reachability{Status: models.ReachPotentiallyReachable}}
	}
	applyProductionScope(a, components, findings)
	applyNotLoaded(a, components, findings)

	require.Equal(t, models.ReachPotentiallyReachable, findings[0].Reachability.Status)
	require.Equal(t, models.ReachNotReached, findings[1].Reachability.Status)
	require.Equal(t, models.TierLoaded, findings[1].Reachability.Tier)
	require.Equal(t, models.ReachNotReached, findings[2].Reachability.Status, "not loaded outranks development-only")
	require.Contains(t, findings[2].Reachability.Reason, "installed only for request")
}
