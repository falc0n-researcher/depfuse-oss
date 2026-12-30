package resolve

import (
	"os"
	"testing"
)

// TestMain keeps the tree cache out of the user's ~/.depfuse/deptree.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "depfuse-deptree-")
	if err != nil {
		panic(err)
	}
	os.Setenv("DEPFUSE_TREE_CACHE", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
