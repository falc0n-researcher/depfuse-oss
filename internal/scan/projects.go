package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/gitrepo"
	"github.com/falc0n-researcher/depfuse-oss/internal/resolve"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// project is one npm project to scan: a directory with a package.json, and
// usually a lockfile, that no other located project covers as a workspace.
type project struct {
	Input string // the input as given: a path or a repository URL
	Root  string // the input's directory (a clone, for a URL)
	Dir   string // absolute project directory
}

// Label names the project in a combined report: the input, then the path
// inside it.
func (p project) Label() string {
	rel, err := filepath.Rel(p.Root, p.Dir)
	name := filepath.Base(p.Root)
	if gitrepo.IsGitHubURL(p.Input) {
		name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(p.Input, "https://"), "github.com/"), "/"), ".git")
	}
	if err != nil || rel == "." {
		return name
	}
	return name + "/" + filepath.ToSlash(rel)
}

// discoverySkipDirs are never searched for projects: installed packages,
// vendored code, and fixtures that ship with tests rather than run.
var discoverySkipDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "jspm_packages": true,
	"vendor": true, "third_party": true,
	"testdata": true, "fixtures": true, "__fixtures__": true,
}

// locateProjects finds every project under each input. A directory with a
// package.json at the top is a project, as before; so is every directory
// below with its own lockfile that is not a workspace of one already found.
// Lockfiles in skipped directories are reported, never silently dropped.
func (r *Runner) locateProjects(opts Options) ([]project, []models.SkippedLockfile, error) {
	var inputs []string
	switch {
	case opts.RepoURL != "":
		inputs = append(inputs, opts.RepoURL)
	case opts.Path != "":
		inputs = append(inputs, opts.Path)
	default:
		inputs = append(inputs, ".")
	}
	inputs = append(inputs, opts.Inputs...)

	var out []project
	var skipped []models.SkippedLockfile
	for _, in := range inputs {
		root, err := prepareInput(in, opts.RepoRef)
		if err != nil {
			return nil, nil, err
		}
		dirs, skip, err := discoverProjects(root)
		if err != nil {
			return nil, nil, err
		}
		for _, s := range skip {
			rel, _ := filepath.Rel(root, s.Path)
			s.Path = project{Input: in, Root: root, Dir: root}.Label() + "/" + filepath.ToSlash(rel)
			skipped = append(skipped, s)
		}
		if len(dirs) == 0 {
			if len(inputs) == 1 {
				return nil, nil, fmt.Errorf("no npm project found under %s: no package.json at the top and no lockfile below", in)
			}
			fmt.Fprintf(osStderr(), "warning: no npm project found under %s; skipped\n", in)
			continue
		}
		for _, d := range dirs {
			out = append(out, project{Input: in, Root: root, Dir: d})
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("no npm project found in %d inputs", len(inputs))
	}
	return out, skipped, nil
}

func prepareInput(in, ref string) (string, error) {
	if gitrepo.IsGitHubURL(in) {
		return gitrepo.Clone(in, ref)
	}
	root, err := resolve.NormalizeScanRoot(in)
	if err != nil {
		return "", err
	}
	return filepath.Abs(root)
}

// discoverProjects returns the project directories under root, shallowest
// first, and lockfiles found in skipped directories.
func discoverProjects(root string) ([]string, []models.SkippedLockfile, error) {
	var lockDirs []string
	var skipped []models.SkippedLockfile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != root && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "bower_components" || name == "jspm_packages") {
			return filepath.SkipDir
		}
		if p != root && discoverySkipDirs[name] {
			_ = filepath.WalkDir(p, func(q string, e fs.DirEntry, err error) error {
				if err != nil || !e.IsDir() {
					return nil
				}
				if e.Name() == "node_modules" || (q != p && strings.HasPrefix(e.Name(), ".")) {
					return filepath.SkipDir
				}
				if resolve.HasLockfile(q) {
					skipped = append(skipped, models.SkippedLockfile{Path: q, Reason: "in a " + name + " directory"})
				}
				return nil
			})
			return filepath.SkipDir
		}
		if resolve.HasLockfile(p) {
			lockDirs = append(lockDirs, p)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	candidates := lockDirs
	if fileExists(filepath.Join(root, "package.json")) && (len(lockDirs) == 0 || lockDirs[0] != root) {
		candidates = append([]string{root}, lockDirs...)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return strings.Count(candidates[i], string(filepath.Separator)) < strings.Count(candidates[j], string(filepath.Separator))
	})

	covered := map[string]bool{}
	var out []string
	for _, dir := range candidates {
		if covered[dir] {
			continue
		}
		if !fileExists(filepath.Join(dir, "package.json")) {
			skipped = append(skipped, models.SkippedLockfile{Path: dir, Reason: "no package.json next to the lockfile"})
			continue
		}
		out = append(out, dir)
		covered[dir] = true
		manifests, err := resolve.ProjectManifests(dir)
		if err != nil {
			continue
		}
		for _, m := range manifests {
			covered[filepath.Dir(m)] = true
		}
	}
	sort.Strings(out)
	return out, skipped, nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}
