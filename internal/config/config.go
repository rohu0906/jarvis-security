// Package config centralizes all environment-based configuration for the
// service. Nothing here is hardcoded: every secret and tunable comes from
// the environment so the binary can be deployed without code changes.
package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config holds every setting the service needs at runtime.
type Config struct {
	Port string

	// Anthropic / Claude
	AnthropicAPIKey string
	ClaudeModel     string

	// Threat intel provider keys. Empty string means "not configured";
	// callers must skip that provider gracefully rather than failing.
	NVDAPIKey     string
	VirusTotalKey string
	AbuseIPDBKey  string
	ShodanKey     string
	OTXKey        string

	// APIKeysFile points to a JSON file mapping caller API keys to roles.
	// See internal/auth for the schema.
	APIKeysFile string

	// AuditLogPath is where structured audit log lines are appended.
	// If empty, audit logs go to stdout only.
	AuditLogPath string

	// RateLimitPerMinute is the default number of requests a single
	// caller API key may make per rolling minute.
	RateLimitPerMinute int

	// CacheTTL controls how long IOC/CVE lookups are cached in memory
	// before being re-fetched from upstream providers.
	CacheTTL time.Duration

	// HTTPTimeout bounds every outbound call to a threat intel provider
	// or to the Claude API.
	HTTPTimeout time.Duration
}

// Load reads configuration from the environment, applying sane defaults
// for anything not explicitly set. It never panics; missing optional
// keys are simply left blank so the service can still run in a degraded
// (fewer-sources) mode, which is preferable to refusing to start.
func Load() (*Config, error) {
	cfg := &Config{
		Port:               getEnvDefault("PORT", "8080"),
		AnthropicAPIKey:    os.Getenv("ANTHROPIC_API_KEY"),
		ClaudeModel:        getEnvDefault("CLAUDE_MODEL", "claude-sonnet-5"),
		NVDAPIKey:          os.Getenv("NVD_API_KEY"),
		VirusTotalKey:      os.Getenv("VT_API_KEY"),
		AbuseIPDBKey:       os.Getenv("ABUSEIPDB_API_KEY"),
		ShodanKey:          os.Getenv("SHODAN_API_KEY"),
		OTXKey:             os.Getenv("OTX_API_KEY"),
		APIKeysFile:        getEnvDefault("API_KEYS_FILE", "api_keys.json"),
		AuditLogPath:       os.Getenv("AUDIT_LOG_PATH"),
		RateLimitPerMinute: getEnvIntDefault("RATE_LIMIT_PER_MINUTE", 30),
		CacheTTL:           getEnvDurationDefault("CACHE_TTL", 15*time.Minute),
		HTTPTimeout:        getEnvDurationDefault("HTTP_TIMEOUT", 10*time.Second),
	}

	if cfg.AnthropicAPIKey == "" {
		return nil, fmt.Errorf("ANTHROPIC_API_KEY is required")
	}

	return cfg, nil
}

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvIntDefault(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getEnvDurationDefault(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}
