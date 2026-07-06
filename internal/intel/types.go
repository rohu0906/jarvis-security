// Package intel implements clients for each external threat intelligence
// provider (NVD, VirusTotal, AbuseIPDB, Shodan, AlienVault OTX). Every
// client follows the same shape: a constructor taking an API key and
// http.Client, and a lookup method returning a Result. Partial failures
// (one provider down, unconfigured, or rate-limited) never abort the
// overall request -- they're recorded in Result.Error and surfaced to
// the caller alongside whatever other providers succeeded.
package intel

// Source identifies which provider a Result came from.
type Source string

const (
	SourceNVD        Source = "nvd"
	SourceVirusTotal Source = "virustotal"
	SourceAbuseIPDB  Source = "abuseipdb"
	SourceShodan     Source = "shodan"
	SourceOTX        Source = "otx"
)

// Result is the normalized output of any single provider lookup.
// RawFields holds provider-specific text that may need prompt-injection
// screening before being handed to Claude (see internal/security).
type Result struct {
	Source    Source            `json:"source"`
	Queried   string            `json:"queried"`
	Found     bool              `json:"found"`
	Summary   string            `json:"summary,omitempty"`
	Score     float64           `json:"score,omitempty"` // meaning varies by provider; documented per-client
	RawFields map[string]string `json:"-"`
	Error     string            `json:"error,omitempty"`
	// LatencyMillis is stored as plain milliseconds (not time.Duration)
	// because encoding/json marshals time.Duration as raw nanoseconds,
	// which would silently mislabel this field.
	LatencyMillis int64 `json:"latency_ms"`
}

// IOCType enumerates the kinds of indicators the service can look up.
type IOCType string

const (
	IOCTypeIP     IOCType = "ip"
	IOCTypeDomain IOCType = "domain"
	IOCTypeHash   IOCType = "hash"
	IOCTypeURL    IOCType = "url"
)
