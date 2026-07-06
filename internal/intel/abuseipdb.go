package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// AbuseIPDBClient queries AbuseIPDB for IP address abuse reports and
// reputation scoring. Requires an API key.
type AbuseIPDBClient struct {
	apiKey string
	http   *http.Client
}

func NewAbuseIPDBClient(apiKey string, timeout time.Duration) *AbuseIPDBClient {
	return &AbuseIPDBClient{apiKey: apiKey, http: &http.Client{Timeout: timeout}}
}

type abuseIPDBResponse struct {
	Data struct {
		IPAddress            string `json:"ipAddress"`
		AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
		CountryCode          string `json:"countryCode"`
		TotalReports         int    `json:"totalReports"`
		ISP                  string `json:"isp"`
		Domain               string `json:"domain"`
	} `json:"data"`
}

// CheckIP looks up abuse reports for a single IPv4/IPv6 address.
func (c *AbuseIPDBClient) CheckIP(ctx context.Context, ip string) Result {
	start := newTimer()
	res := Result{Source: SourceAbuseIPDB, Queried: ip}

	if c.apiKey == "" {
		res.Error = "abuseipdb api key not configured"
		return res
	}

	endpoint := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=90", url.QueryEscape(ip))
	headers := map[string]string{"Key": c.apiKey}

	var body abuseIPDBResponse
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
	res.Score = float64(body.Data.AbuseConfidenceScore)
	res.Summary = fmt.Sprintf("abuse confidence %d%%, %d reports, ISP: %s (%s)",
		body.Data.AbuseConfidenceScore, body.Data.TotalReports, body.Data.ISP, body.Data.CountryCode)
	res.RawFields = map[string]string{"isp": body.Data.ISP, "domain": body.Data.Domain}
	return res
}
