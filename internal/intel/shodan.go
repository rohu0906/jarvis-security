package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ShodanClient queries Shodan for information about internet-exposed
// hosts: open ports, running services/banners, and known vulnerabilities
// Shodan has already flagged for that host. Requires an API key
// (Shodan's free tier has very limited query volume).
type ShodanClient struct {
	apiKey string
	http   *http.Client
}

func NewShodanClient(apiKey string, timeout time.Duration) *ShodanClient {
	return &ShodanClient{apiKey: apiKey, http: &http.Client{Timeout: timeout}}
}

type shodanHostResponse struct {
	IP    string   `json:"ip_str"`
	Ports []int    `json:"ports"`
	Org   string   `json:"org"`
	OS    string   `json:"os"`
	Vulns []string `json:"vulns"`
	Data  []struct {
		Port    int    `json:"port"`
		Product string `json:"product"`
		Banner  string `json:"data"`
	} `json:"data"`
}

// HostInfo looks up everything Shodan knows about a given IP address.
func (c *ShodanClient) HostInfo(ctx context.Context, ip string) Result {
	start := newTimer()
	res := Result{Source: SourceShodan, Queried: ip}

	if c.apiKey == "" {
		res.Error = "shodan api key not configured"
		return res
	}

	endpoint := fmt.Sprintf("https://api.shodan.io/shodan/host/%s?key=%s", url.PathEscape(ip), url.QueryEscape(c.apiKey))

	var body shodanHostResponse
	status, err := doJSONGet(ctx, c.http, endpoint, nil, &body)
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
	res.Score = float64(len(body.Vulns))
	portStrs := make([]string, len(body.Ports))
	for i, p := range body.Ports {
		portStrs[i] = fmt.Sprintf("%d", p)
	}
	res.Summary = fmt.Sprintf("org: %s, open ports: [%s], known vulns flagged: %d",
		body.Org, strings.Join(portStrs, ", "), len(body.Vulns))
	res.RawFields = map[string]string{"org": body.Org, "os": body.OS}
	return res
}
