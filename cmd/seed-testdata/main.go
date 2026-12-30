package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/falc0n-researcher/depfuse-oss/internal/testdata"
	"github.com/falc0n-researcher/depfuse-oss/internal/testutil/httpcassette"
)

func main() {
	demo := flag.Bool("demo", false, "seed demo_package/intel.db for CFP booth demo")
	flag.Parse()

	repoRoot, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var dbPath string
	var roots []string
	if *demo {
		dbPath, _ = testdata.DemoPaths(repoRoot)
		roots = []string{filepath.Join(repoRoot, testdata.DemoFixtureRoot)}
	} else {
		dbPath, _ = testdata.DefaultPaths(repoRoot)
		roots = []string{filepath.Join(repoRoot, testdata.DemoFixtureRoot), filepath.Join(repoRoot, "testdata/express-app"), filepath.Join(repoRoot, "testdata/next-app")}
	}

	// Replays testdata/cassettes/seed.json.gz by default so seeding is
	// deterministic and works offline; DEPFUSE_CASSETTE=off seeds from live APIs.
	restore, err := httpcassette.Use(httpcassette.Path(repoRoot))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cleanupTrees, err := httpcassette.UseTreeCache(repoRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer cleanupTrees()
	if err := testdata.SeedIntelDB(dbPath, roots...); err != nil {
		cleanupTrees()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := restore(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Seeded %s from %s\n", dbPath, filepath.Join(roots...))
}
