package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// doJSONGet performs a GET request with the given headers and decodes a
// JSON response body into out. It returns the raw status code so callers
// can distinguish "not found" (404, often meaning clean/unknown IOC) from
// genuine errors.
func doJSONGet(ctx context.Context, client *http.Client, url string, headers map[string]string, out any) (statusCode int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, fmt.Errorf("building request: %w", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, fmt.Errorf("reading response body: %w", err)
	}

	// 404s commonly mean "no record found" for these APIs rather than a
	// hard error -- callers decide how to interpret that per-provider.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if len(body) > 0 && out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				return resp.StatusCode, fmt.Errorf("decoding response: %w", err)
			}
		}
		return resp.StatusCode, nil
	}

	return resp.StatusCode, fmt.Errorf("upstream returned status %d: %s", resp.StatusCode, truncate(string(body), 300))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}

func newTimer() time.Time {
	return time.Now()
}
