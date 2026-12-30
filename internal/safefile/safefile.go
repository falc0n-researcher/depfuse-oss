// Package safefile reads files that come with a scanned project. The project
// may be hostile: a package-lock.json that links to /dev/zero never ends, and
// opening a named pipe never returns.
package safefile

import (
	"fmt"
	"io"
	"os"
)

const (
	// MaxLockfile caps lockfiles; the largest seen in public repositories are
	// a few tens of MiB.
	MaxLockfile = 256 << 20
	// MaxConfig caps manifests and depfuse's own configuration files.
	MaxConfig = 16 << 20
)

// Read returns the contents of a regular file of at most limit bytes.
// Symbolic links are followed, so what they lead to must be a regular file.
func Read(path string, limit int64) ([]byte, error) {
	// Checked before opening: opening a named pipe blocks.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, limit>>20)
	}
	return data, nil
}
