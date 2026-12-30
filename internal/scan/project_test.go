package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestProjectRole(t *testing.T) {
	for name, tc := range map[string]struct {
		manifest  string
		hasSource bool
		want      string
	}{
		"docusaurus":         {`{"dependencies":{"@docusaurus/core":"3.8.0","react":"19.0.0"}}`, true, models.RoleDocsSite},
		"semantic-release":   {`{"devDependencies":{"semantic-release":"24.0.0"}}`, false, models.RoleReleaseTooling},
		"release in js repo": {`{"devDependencies":{"semantic-release":"24.0.0"}}`, true, ""},
		"app":                {`{"dependencies":{"express":"4.21.0"}}`, true, ""},
	} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(tc.manifest), 0o644))
		r := projectRole(dir, tc.hasSource)
		if tc.want == "" {
			require.Nil(t, r, name)
			continue
		}
		require.NotNil(t, r, name)
		require.Equal(t, tc.want, r.Kind, name)
		require.NotEmpty(t, r.Reason, name)
	}
}
