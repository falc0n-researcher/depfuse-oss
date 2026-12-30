package gitrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsGitHubURL(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"https://github.com/fatihtuzunn/vulnerable_react_app", true},
		{"https://github.com/expressjs/express.git", true},
		{"https://github.com/vercel/next.js", true},
		{"https://github.com/vercel/next.js/", true},
		{"http://github.com/owner/repo", true}, // cloned over https
		{"./testdata/next-app", false},
		{"https://gitlab.com/owner/repo", false},
		{"https://github.com/owner", false},
		{"https://github.com/../repo", false},
		{"https://github.com/owner/..", false},
		{"https://github.com/owner/repo/tree/main", false},
		{"https://github.com/owner/repo --upload-pack=x", false},
	}
	for _, tc := range tests {
		if got := IsGitHubURL(tc.in); got != tc.want {
			t.Errorf("IsGitHubURL(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCachePathsDoNotCollide(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range [][3]string{{"a-b", "c", ""}, {"a", "b-c", ""}, {"a", "b-c", "v1"}, {"a", "b-c", "x/v1"}, {"a", "b-c", "x%2Fv1"}, {"a", "b-c", "../../.."}} {
		p := cachePath("/r", c[0], c[1], c[2])
		if seen[p] || !strings.HasPrefix(p, "/r/") || strings.Count(p, "/") != 4 {
			t.Errorf("%v: bad or repeated cache path %s", c, p)
		}
		seen[p] = true
	}
}

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Git is told to read github.com from a local folder, so this needs no network.
func TestCloneFollowsRefAndUpdates(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base := t.TempDir()
	up := filepath.Join(base, "o", "r.git")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatal(err)
	}
	commit := func(text string) {
		if err := os.WriteFile(filepath.Join(up, "f"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, up, "add", "f")
		run(t, up, "commit", "-qm", text)
	}
	run(t, up, "init", "-q")
	commit("one")
	run(t, up, "branch", "old")
	commit("two")

	// Another repository, named by GIT_DIR as in a git hook, must stay as it is.
	mine := filepath.Join(base, "mine")
	if err := os.MkdirAll(mine, 0o755); err != nil {
		t.Fatal(err)
	}
	run(t, mine, "init", "-q")
	run(t, mine, "commit", "-qm", "mine", "--allow-empty")
	head := run(t, mine, "rev-parse", "HEAD")

	t.Setenv("HOME", filepath.Join(base, "home"))
	t.Setenv("USERPROFILE", filepath.Join(base, "home"))
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "url."+filepath.ToSlash(base)+"/.insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", "https://github.com/")
	check := func(ref, want string) {
		t.Helper()
		os.Setenv("GIT_DIR", filepath.Join(mine, ".git"))
		dir, err := Clone("https://github.com/o/r", ref)
		os.Unsetenv("GIT_DIR")
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "f"))
		if err != nil || string(b) != want {
			t.Errorf("ref %q: got %q, %v, want %q", ref, b, err, want)
		}
	}
	check("", "two")
	check("old", "one")
	commit("three")
	check("", "three")
	if got := run(t, mine, "rev-parse", "HEAD"); got != head {
		t.Errorf("the repository in GIT_DIR moved from %s to %s", head, got)
	}
	if _, err := Clone("https://github.com/o/r", "no-such-ref"); err == nil {
		t.Error("a missing ref scanned something")
	}
	if _, err := Clone("https://github.com/o/r", "--upload-pack=x"); err == nil {
		t.Error("a ref that is an option was accepted")
	}
}
