package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// CISAKEVURL is CISA's Known Exploited Vulnerabilities catalog (public
// domain, no token).
const CISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// CISAKEVIDPrefix marks artifacts from the CISA catalog (source KEV), so
// evidence can name CISA rather than VulnCheck.
const CISAKEVIDPrefix = "CISA-KEV:"

// CISAKEV ingests the CISA KEV catalog.
type CISAKEV struct {
	URL string // test override
}

func (f *CISAKEV) Name() string { return "CISA_KEV" }

func (f *CISAKEV) Fetch(ctx context.Context, runID string) ([]intel.NormalizedRecord, error) {
	url := CISAKEVURL
	if f.URL != "" {
		url = f.URL
	}
	status, body, err := FetchHTTPStatus(ctx, url)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("CISA KEV: http %d", status)
	}
	return ParseCISAKEV(body, runID)
}

type cisaKEVCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ParseCISAKEV turns the CISA catalog JSON into KEV artifacts.
func ParseCISAKEV(data []byte, runID string) ([]intel.NormalizedRecord, error) {
	var cat cisaKEVCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, fmt.Errorf("CISA KEV: parse JSON: %w", err)
	}
	var out []intel.NormalizedRecord
	for _, v := range cat.Vulnerabilities {
		cve := strings.TrimSpace(v.CVEID)
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		observed, err := time.Parse("2006-01-02", v.DateAdded)
		if err != nil {
			observed = time.Now().UTC()
		}
		extra := map[string]string{"cisa_date_added": observed.Format(time.RFC3339)}
		if strings.EqualFold(v.KnownRansomware, "Known") {
			extra["ransomware"] = "known"
		}
		title := strings.TrimSpace(v.VulnerabilityName)
		if title == "" {
			title = strings.TrimSpace(v.VendorProject + " " + v.Product)
		}
		out = append(out, intel.NormalizedRecord{
			CanonicalID: cve,
			Aliases:     []intel.AliasInput{{Alias: cve, AliasType: "CVE"}},
			Artifact: intel.ArtifactInput{
				ID: CISAKEVIDPrefix + cve, Source: models.SourceKEV, TrustClass: models.TrustAuthoritative,
				Title: title, URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve,
				ObservedAt: observed, FeedRunID: runID, Extra: extra,
			},
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("CISA KEV: parsed 0 entries")
	}
	return out, nil
}
