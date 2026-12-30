package resolve

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspacesStayInTheRepository(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{"repo/.git", "repo/app/pkgs/a", "repo/shared/b", "private/c"} {
		dir := filepath.Join(base, d)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ExpandWorkspaceGlobs(filepath.Join(base, "repo", "app"), []string{"pkgs/*", "../shared/*", "../../private/*"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("manifests = %v, want pkgs/a and ../shared/b only", got)
	}
}
