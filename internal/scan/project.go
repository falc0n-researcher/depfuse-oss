package scan

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/purl"
	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// projectRef names the application at root from its package.json, or
// returns nil when there is no named root manifest.
func projectRef(root string) *models.ProjectRef {
	data, err := safefile.Read(filepath.Join(root, "package.json"), safefile.MaxConfig)
	if err != nil {
		return nil
	}
	var pj struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &pj) != nil || strings.TrimSpace(pj.Name) == "" {
		return nil
	}
	ref := &models.ProjectRef{Name: pj.Name, Version: pj.Version}
	if pj.Version != "" {
		ref.PURL = purl.NPM(pj.Name, pj.Version)
	} else {
		ref.PURL = strings.TrimSuffix(purl.NPM(pj.Name, ""), "@")
	}
	return ref
}

// docsGenerators are static-site generators for documentation. A lockfile
// whose manifest depends on one builds a docs site.
var docsGenerators = []string{
	"@docusaurus/core", "vitepress", "vuepress", "@vuepress/core", "@astrojs/starlight",
	"nextra", "nextra-theme-docs", "docsify-cli", "@antora/cli", "fumadocs-core", "@redocly/cli",
}

// releaseTools automate versioning and publishing.
var releaseTools = []string{
	"semantic-release", "release-it", "standard-version", "@changesets/cli", "release-please",
}

// projectRole names what a lockfile's project is for when its manifest makes
// it obvious: a docs site, or release automation in a repository with no
// JavaScript or TypeScript source. It labels results for reports and never
// changes a verdict; nil means an ordinary app or library.
func projectRole(root string, hasSource bool) *models.ProjectRole {
	data, err := safefile.Read(filepath.Join(root, "package.json"), safefile.MaxConfig)
	if err != nil {
		return nil
	}
	var pj struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &pj) != nil {
		return nil
	}
	declared := func(name string) bool {
		_, prod := pj.Dependencies[name]
		_, dev := pj.DevDependencies[name]
		return prod || dev
	}
	for _, g := range docsGenerators {
		if declared(g) {
			return &models.ProjectRole{
				Kind:   models.RoleDocsSite,
				Reason: "package.json declares " + g + ", a documentation site generator",
			}
		}
	}
	if !hasSource {
		for _, t := range releaseTools {
			if declared(t) {
				return &models.ProjectRole{
					Kind:   models.RoleReleaseTooling,
					Reason: "package.json declares " + t + " and the project has no JavaScript or TypeScript source, so the lockfile supports release automation",
				}
			}
		}
	}
	return nil
}
