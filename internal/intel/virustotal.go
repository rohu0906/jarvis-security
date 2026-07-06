package intel

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// VirusTotalClient queries the VirusTotal v3 API. Requires an API key;
// the free tier is rate-limited to roughly 4 requests/minute, which is
// why lookups are cached upstream (see internal/cache).
type VirusTotalClient struct {
	apiKey string
	http   *http.Client
}

func NewVirusTotalClient(apiKey string, timeout time.Duration) *VirusTotalClient {
	return &VirusTotalClient{apiKey: apiKey, http: &http.Client{Timeout: timeout}}
}

type vtResponse struct {
	Data struct {
		Attributes struct {
			LastAnalysisStats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Harmless   int `json:"harmless"`
				Undetected int `json:"undetected"`
			} `json:"last_analysis_stats"`
			Reputation     int    `json:"reputation"`
			MeaningfulName string `json:"meaningful_name"`
		} `json:"attributes"`
	} `json:"data"`
}

// Check looks up an IOC of the given type. iocType must be one of
// IOCTypeHash, IOCTypeURL, IOCTypeIP, IOCTypeDomain.
func (c *VirusTotalClient) Check(ctx context.Context, iocType IOCType, ioc string) Result {
	start := newTimer()
	res := Result{Source: SourceVirusTotal, Queried: ioc}

	if c.apiKey == "" {
		res.Error = "virustotal api key not configured"
		return res
	}

	var endpoint string
	switch iocType {
	case IOCTypeHash:
		endpoint = fmt.Sprintf("https://www.virustotal.com/api/v3/files/%s", url.PathEscape(ioc))
	case IOCTypeIP:
		endpoint = fmt.Sprintf("https://www.virustotal.com/api/v3/ip_addresses/%s", url.PathEscape(ioc))
	case IOCTypeDomain:
		endpoint = fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s", url.PathEscape(ioc))
	case IOCTypeURL:
		// VirusTotal v3 identifies URLs by the URL-safe base64 of the URL
		// with trailing '=' stripped, per their documented convention.
		id := base64.URLEncoding.EncodeToString([]byte(ioc))
		id = strings.TrimRight(id, "=")
		endpoint = fmt.Sprintf("https://www.virustotal.com/api/v3/urls/%s", id)
	default:
		res.Error = fmt.Sprintf("unsupported ioc type for virustotal: %s", iocType)
		return res
	}

	headers := map[string]string{"x-apikey": c.apiKey}

	var body vtResponse
	status, err := doJSONGet(ctx, c.http, endpoint, headers, &body)
	res.LatencyMillis = time.Since(start).Milliseconds()
	if err != nil {
		if status == 404 {
			res.Found = false
			return res
		}
		res.Error = err.Error()
		return res
	}

	res.Found = true
	stats := body.Data.Attributes.LastAnalysisStats
	total := stats.Malicious + stats.Suspicious + stats.Harmless + stats.Undetected
	res.Score = float64(stats.Malicious)
	res.Summary = fmt.Sprintf("%d/%d engines flagged malicious, %d suspicious (reputation score %d)",
		stats.Malicious, total, stats.Suspicious, body.Data.Attributes.Reputation)
	if body.Data.Attributes.MeaningfulName != "" {
		res.RawFields = map[string]string{"name": body.Data.Attributes.MeaningfulName}
	}
	return res
}
