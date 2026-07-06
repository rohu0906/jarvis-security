package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NVDClient queries the NIST National Vulnerability Database.
// The API key is optional: NVD allows unauthenticated requests at a much
// lower rate limit (5 req/30s vs 50 req/30s with a key).
type NVDClient struct {
	apiKey string
	http   *http.Client
}

func NewNVDClient(apiKey string, timeout time.Duration) *NVDClient {
	return &NVDClient{apiKey: apiKey, http: &http.Client{Timeout: timeout}}
}

// nvdResponse mirrors the small slice of the NVD 2.0 API response shape
// that this service actually uses.
type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CvssMetricV31 []struct {
					CvssData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// GetByCVE looks up a specific CVE ID, e.g. "CVE-2021-41773".
func (c *NVDClient) GetByCVE(ctx context.Context, cveID string) Result {
	start := newTimer()
	res := Result{Source: SourceNVD, Queried: cveID}

	endpoint := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=%s", url.QueryEscape(cveID))
	headers := map[string]string{}
	if c.apiKey != "" {
		headers["apiKey"] = c.apiKey
	}

	var body nvdResponse
	status, err := doJSONGet(ctx, c.http, endpoint, headers, &body)
	res.LatencyMillis = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if status == 404 || body.TotalResults == 0 || len(body.Vulnerabilities) == 0 {
		res.Found = false
		return res
	}

	cve := body.Vulnerabilities[0].CVE
	res.Found = true
	desc := firstEnglishDescription(cve.Descriptions)
	res.RawFields = map[string]string{"description": desc}

	if len(cve.Metrics.CvssMetricV31) > 0 {
		res.Score = cve.Metrics.CvssMetricV31[0].CvssData.BaseScore
		res.Summary = fmt.Sprintf("%s: CVSS %.1f (%s)", cve.ID, res.Score, cve.Metrics.CvssMetricV31[0].CvssData.BaseSeverity)
	} else {
		res.Summary = fmt.Sprintf("%s: found, no CVSS v3.1 score available", cve.ID)
	}
	return res
}

// SearchByKeyword searches NVD for CVEs matching a free-text keyword,
// typically a product name (optionally with version), e.g. "apache 2.4.49".
// It returns up to the first few matches summarized into one Result.
func (c *NVDClient) SearchByKeyword(ctx context.Context, keyword string) Result {
	start := newTimer()
	res := Result{Source: SourceNVD, Queried: keyword}

	endpoint := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s&resultsPerPage=5", url.QueryEscape(keyword))
	headers := map[string]string{}
	if c.apiKey != "" {
		headers["apiKey"] = c.apiKey
	}

	var body nvdResponse
	status, err := doJSONGet(ctx, c.http, endpoint, headers, &body)
	res.LatencyMillis = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if status == 404 || body.TotalResults == 0 {
		res.Found = false
		return res
	}

	res.Found = true
	var ids []string
	var topScore float64
	for _, v := range body.Vulnerabilities {
		ids = append(ids, v.CVE.ID)
		if len(v.CVE.Metrics.CvssMetricV31) > 0 {
			s := v.CVE.Metrics.CvssMetricV31[0].CvssData.BaseScore
			if s > topScore {
				topScore = s
			}
		}
	}
	res.Score = topScore
	res.Summary = fmt.Sprintf("%d matching CVEs found (showing %d), highest CVSS %.1f: %s",
		body.TotalResults, len(ids), topScore, strings.Join(ids, ", "))
	return res
}

func firstEnglishDescription(descs []struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}) string {
	for _, d := range descs {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}
