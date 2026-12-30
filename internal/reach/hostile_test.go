package reach

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary act as the parser child.
func TestMain(m *testing.M) {
	if os.Getenv("DEPFUSE_TEST_PARSE_CHILD") == "1" {
		if err := ParseChild(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func useParseChild(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ParseCommand = func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, self)
		cmd.Env = append(os.Environ(), "DEPFUSE_TEST_PARSE_CHILD=1")
		return cmd
	}
	t.Cleanup(func() { ParseCommand = nil })
}

func TestParserCrashLeavesFileUnread(t *testing.T) {
	useParseChild(t)
	dir := t.TempDir()
	src := "require('lodash').template(x);" + strings.Repeat("{", 900_000) + strings.Repeat("}", 900_000)
	if err := os.WriteFile(filepath.Join(dir, "deep.js"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	if idx.Failed["deep.js"] == "" {
		t.Error("the file is not marked as failed")
	}
	if files := idx.mentionedUntraced("lodash", nil); len(files) != 1 {
		t.Errorf("lodash mentioned in %v, want deep.js: the finding must stay open", files)
	}
}

func TestParseChildGivesTheSameModule(t *testing.T) {
	src := []byte("const _ = require('lodash'); _.template(x)\n//" + strings.Repeat("x", inProcessBytes))
	want := parseSource("a.js", src)
	useParseChild(t)
	got := parseSource("a.js", src)
	if got == nil || len(want.Refs) == 0 || len(got.Refs) != len(want.Refs) || len(got.MemberCalls) != len(want.MemberCalls) {
		t.Errorf("child parsed %+v, want %+v", got, want)
	}
}

func TestLinkOutsideKeepsFindingsOpen(t *testing.T) {
	base := t.TempDir()
	app, shared := filepath.Join(base, "app"), filepath.Join(base, "shared")
	for _, d := range []string{filepath.Join(app, "lib"), shared} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("lib", filepath.Join(app, "inner")); err != nil {
		t.Skip(err)
	}
	idx, err := Build(app)
	if err != nil || len(idx.outside) != 0 {
		t.Errorf("a link inside the project counted as outside: %v, %v", idx.outside, err)
	}
	if err := os.Symlink(shared, filepath.Join(app, "src")); err != nil {
		t.Fatal(err)
	}
	if idx, err = Build(app); err != nil || len(idx.outside) != 1 || idx.outside[0] != "src" {
		t.Errorf("outside = %v, %v, want [src]", idx.outside, err)
	}
	if _, ok := (&Analyzer{Index: idx}).LoadedSet(nil); ok {
		t.Error("claimed to know what is loaded despite source outside the folder")
	}
}

func TestLongWordIsLinear(t *testing.T) {
	start := time.Now()
	addTokens(map[string]bool{}, "a"+strings.Repeat(".b", 1_000_000))
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}
