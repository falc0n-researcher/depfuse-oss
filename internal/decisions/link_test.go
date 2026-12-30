package decisions

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "decisions.yaml")
	if err := os.Symlink(victim, p); err != nil {
		t.Skip(err)
	}
	if err := Save(File{Path: p}); err == nil {
		t.Error("saved through a link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("the linked file was overwritten: %q", b)
	}
}
