package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// OTXClient queries AlienVault Open Threat Exchange for community-reported
// "pulses" (threat reports) referencing a given indicator.
type OTXClient struct {
	apiKey string
	http   *http.Client
}

func NewOTXClient(apiKey string, timeout time.Duration) *OTXClient {
	return &OTXClient{apiKey: apiKey, http: &http.Client{Timeout: timeout}}
}

type otxResponse struct {
	PulseInfo struct {
		Count  int `json:"count"`
		Pulses []struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		} `json:"pulses"`
	} `json:"pulse_info"`
}

// otxSection maps our IOCType to OTX's URL path segment for the
// "indicators" endpoint.
func otxSection(t IOCType) (string, error) {
	switch t {
	case IOCTypeIP:
		return "IPv4", nil
	case IOCTypeDomain:
		return "domain", nil
	case IOCTypeHash:
		return "file", nil
	case IOCTypeURL:
		return "url", nil
	default:
		return "", fmt.Errorf("unsupported ioc type for otx: %s", t)
	}
}

// GetIndicator looks up community pulses referencing the given IOC.
func (c *OTXClient) GetIndicator(ctx context.Context, iocType IOCType, ioc string) Result {
	start := newTimer()
	res := Result{Source: SourceOTX, Queried: ioc}

	if c.apiKey == "" {
		res.Error = "otx api key not configured"
		return res
	}

	section, err := otxSection(iocType)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	endpoint := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/%s/%s/general", section, url.PathEscape(ioc))
	headers := map[string]string{"X-OTX-API-KEY": c.apiKey}

	var body otxResponse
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

	res.Found = body.PulseInfo.Count > 0
	res.Score = float64(body.PulseInfo.Count)
	if res.Found {
		var names []string
		for i, p := range body.PulseInfo.Pulses {
			if i >= 3 {
				break
			}
			names = append(names, p.Name)
		}
		res.Summary = fmt.Sprintf("%d community pulses reference this indicator", body.PulseInfo.Count)
		res.RawFields = map[string]string{}
		for i, n := range names {
			res.RawFields[fmt.Sprintf("pulse_%d_name", i)] = n
		}
	} else {
		res.Summary = "no community pulses reference this indicator"
	}
	return res
}
