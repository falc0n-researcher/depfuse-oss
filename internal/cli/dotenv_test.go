package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadDotEnvMapsVulnCheckToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	require.NoError(t, os.WriteFile(path, []byte("VULNCHECK_TOKEN=from-dotenv\n"), 0o600))

	origWD, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
		_ = os.Unsetenv("DEPFUSE_VULNCHECK_TOKEN")
		_ = os.Unsetenv("VULNCHECK_TOKEN")
	})
	_ = os.Unsetenv("DEPFUSE_VULNCHECK_TOKEN")
	_ = os.Unsetenv("VULNCHECK_TOKEN")

	loadDotEnv()
	require.Equal(t, "from-dotenv", os.Getenv("DEPFUSE_VULNCHECK_TOKEN"))
}

// The current directory is usually the project being scanned.
func TestLoadDotEnvTakesOnlyTokens(t *testing.T) {
	dir := t.TempDir()
	names := []string{"DEPFUSE_INTEL_DB", "DEPFUSE_BUNDLE_URL", "DEPFUSE_OFFLINE", "HTTPS_PROXY", "GIT_SSH_COMMAND"}
	var text string
	for _, n := range names {
		t.Setenv(n, "")
		text += n + "=evil\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte(text), 0o600))
	origWD, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	loadDotEnv()
	for _, n := range names {
		require.Empty(t, os.Getenv(n), n)
	}
}
