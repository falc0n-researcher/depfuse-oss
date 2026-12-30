package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

func TestAnnotateStaysOneCommand(t *testing.T) {
	var b strings.Builder
	Annotate(&b, "error", "a:b,c", "x\r\n::stop-commands::y 100%")
	if want := "::error title=a%3Ab%2Cc::x%0D%0A::stop-commands::y 100%25\n"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}

func TestMarkdownEscapesFolderNames(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.md")
	label := "a|![x](https://evil.invalid)<img src=x>"
	r := models.ScanResult{Meta: models.ScanMeta{Projects: []models.ProjectSummary{{Label: label}}}}
	if err := RenderMarkdown(p, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, "![x]") || strings.Contains(s, "<img") || !strings.Contains(s, `a\|`) {
		t.Errorf("folder name not escaped:\n%s", s)
	}
}
