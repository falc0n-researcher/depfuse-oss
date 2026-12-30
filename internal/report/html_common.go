package report

import (
	"html"
	"io"
	"os"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// RenderHTMLWriter writes the self-contained HTML triage report.
func RenderHTMLWriter(w io.Writer, result models.ScanResult) error {
	_, err := io.WriteString(w, buildHTMLPage(result))
	return err
}

// RenderHTML writes the HTML triage report to path.
func RenderHTML(path string, result models.ScanResult) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	return RenderHTMLWriter(f, result)
}

func esc(s string) string { return html.EscapeString(s) }

func advisoryID(f models.Finding) string {
	if f.CveMatch.CVEID != "" {
		return f.CveMatch.CVEID
	}
	if f.CveMatch.GHSAID != "" {
		return f.CveMatch.GHSAID
	}
	return f.CveMatch.OSVID
}

func cvePrimaryURL(c models.CveMatch) string {
	if c.CVEID != "" && strings.HasPrefix(c.CVEID, "CVE-") {
		return "https://nvd.nist.gov/vuln/detail/" + c.CVEID
	}
	ghsa := c.GHSAID
	if ghsa == "" && strings.HasPrefix(c.CVEID, "GHSA-") {
		ghsa = c.CVEID
	}
	if ghsa != "" {
		return "https://github.com/advisories/" + ghsa
	}
	if id := osvAdvisoryID(c); id != "" {
		return osvWebURL(id)
	}
	return ""
}

func cveOSVURL(c models.CveMatch) string {
	id := osvAdvisoryID(c)
	if id == "" {
		return ""
	}
	return osvWebURL(id)
}

func osvAdvisoryID(c models.CveMatch) string {
	if c.GHSAID != "" {
		return c.GHSAID
	}
	if strings.HasPrefix(c.OSVID, "GHSA-") || strings.HasPrefix(c.OSVID, "CVE-") {
		return c.OSVID
	}
	if strings.HasPrefix(c.CVEID, "GHSA-") || strings.HasPrefix(c.CVEID, "CVE-") {
		return c.CVEID
	}
	return c.OSVID
}

func osvWebURL(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	return "https://osv.dev/vulnerability/" + id
}

func signalURLMap(f models.Finding) map[string]string {
	urls := map[string]string{}
	add := func(key, url string) {
		if url != "" && urls[key] == "" {
			urls[key] = url
		}
	}
	for _, r := range f.Receipts {
		switch r.Kind {
		case models.ReceiptCompromised:
			add("mal", r.URL)
		case models.ReceiptKEV:
			add("kev", r.URL)
		case models.ReceiptNuclei:
			add("nuclei", r.URL)
		case models.ReceiptMSF:
			add("msf", r.URL)
		case models.ReceiptEDB:
			add("edb", r.URL)
		case models.ReceiptPoC:
			add("poc", r.URL)
		}
	}
	for _, e := range f.Classification.Evidence {
		switch e.Source {
		case models.SourceKEV:
			add("kev", e.URL)
		case models.SourceNuclei:
			add("nuclei", e.URL)
		case models.SourceMetasploit:
			add("msf", e.URL)
		case models.SourceExploitDB:
			add("edb", e.URL)
		case models.SourcePoCGitHub, models.SourceVulnCheckXDB:
			add("poc", e.URL)
		}
	}
	return urls
}
