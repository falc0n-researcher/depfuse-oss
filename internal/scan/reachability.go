package scan

import (
	"fmt"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/reach"
	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/jsparse"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// assessReachability indexes the application source under root and attaches
// tier-2 reachability evidence to every finding.
func assessReachability(root, repo string, components []models.Component, findings []models.Finding) (*models.ReachabilityMeta, bool, error) {
	syms, err := reach.DefaultSymbols()
	if err != nil {
		return nil, false, fmt.Errorf("load vulnerable-symbol data: %w", err)
	}
	idx, err := reach.Build(root)
	if err != nil {
		return nil, false, fmt.Errorf("index application source: %w", err)
	}
	a := &reach.Analyzer{Index: idx, Symbols: syms, ParserVersion: jsparse.ParserVersion}
	for i := range findings {
		findings[i].Reachability = a.Assess(findings[i].Component, findings[i].CveMatch)
	}
	applyProductionScope(a, components, findings)
	applyNotLoaded(a, components, findings)
	conditions, err := applyConditions(root, repo, findings)
	if err != nil {
		return nil, false, err
	}
	meta := a.Meta()
	meta.ConditionsVersion = conditions
	return meta, idx.Scoped("").HasSource(), nil
}

// applyProductionScope marks findings on packages that npm's lockfile keeps
// out of the production tree. Only an exact scope counts (npm's own "dev"
// flag, with the dependents graph known); scopes guessed from a manifest
// never lower a verdict. A bundler ships whatever app code imports, whichever
// section declares it, so the claim also needs no shipping source file to
// import or name the package or any package that loads it. It runs after the
// source pass and replaces its status: the package may be called by a build
// config, but that code runs only on developer and CI machines.
func applyProductionScope(a *reach.Analyzer, components []models.Component, findings []models.Finding) {
	byName := map[string][]models.Component{}
	for _, c := range components {
		byName[c.Name] = append(byName[c.Name], c)
	}
	for i := range findings {
		c := findings[i].Component
		if c.Scope != models.ScopeDev || !c.ScopeExact || !c.DependentsKnown {
			continue
		}
		blockers, ok := a.ShippedDevDependency(c, reach.Ancestors(c, byName))
		if !ok || len(blockers) > 0 {
			if r := findings[i].Reachability; r != nil && ok {
				r.Unknowns = append(r.Unknowns, fmt.Sprintf("npm marks it development-only, but %s imports it or a package that loads it, so a bundle may ship it", listFiles(blockers)))
			}
			continue
		}
		r := &models.Reachability{
			Status: models.ReachNotInProduction,
			Tier:   models.TierLoaded,
			Reason: fmt.Sprintf("npm's lockfile marks %s@%s as a development dependency%s and no shipping source imports it or a package that loads it, so a production install (npm ci --omit=dev) and the app bundle leave it out; it still runs on developer and CI machines.", c.Name, c.Version, devVia(c)),
		}
		if prev := findings[i].Reachability; prev != nil {
			r.CallPaths = prev.CallPaths
			r.Symbols = prev.Symbols
			r.SymbolSource = prev.SymbolSource
		}
		findings[i].Reachability = r
	}
}

// applyNotLoaded marks findings on packages nothing can load (see
// reach.LoadedSet). It runs last: code that never runs is not reached on any
// machine, which outranks "development-only". A reachable finding is never
// touched; its package is imported, so it is loaded.
func applyNotLoaded(a *reach.Analyzer, components []models.Component, findings []models.Finding) {
	loaded, ok := a.LoadedSet(components)
	if !ok {
		return
	}
	byName := map[string][]models.Component{}
	for _, c := range components {
		byName[c.Name] = append(byName[c.Name], c)
	}
	for i := range findings {
		c := findings[i].Component
		prev := findings[i].Reachability
		if !c.DependentsKnown || loaded[c.Manifest][c.Name] {
			continue
		}
		if prev != nil && prev.Status == models.ReachReachable {
			continue
		}
		r := &models.Reachability{
			Status: models.ReachNotReached,
			Tier:   models.TierLoaded,
			Reason: reach.NotLoadedReason(c, byName),
		}
		if prev != nil {
			r.Symbols = prev.Symbols
			r.SymbolSource = prev.SymbolSource
		}
		findings[i].Reachability = r
	}
}

// applyConditions records, for advisories that state a condition for being
// affected, whether the project meets it. It runs last because the passes
// above replace a finding's reachability.
func applyConditions(root, repo string, findings []models.Finding) (string, error) {
	data, err := reach.DefaultConditions()
	if err != nil {
		return "", fmt.Errorf("load advisory conditions: %w", err)
	}
	cc := &reach.ConditionChecker{Data: data, Root: root, Repo: repo}
	for i := range findings {
		if r := findings[i].Reachability; r != nil {
			r.Condition = cc.Check(findings[i].Component, findings[i].CveMatch)
		}
	}
	return data.Version, nil
}

func listFiles(files []string) string {
	if len(files) <= 2 {
		return strings.Join(files, " and ")
	}
	return fmt.Sprintf("%s and %d more files", files[0], len(files)-1)
}

// devVia names the development dependency that pulls a transitive package in.
func devVia(c models.Component) string {
	if c.Direct || len(c.Path) < 2 {
		return ""
	}
	return " (pulled in by " + c.Path[0] + ")"
}
