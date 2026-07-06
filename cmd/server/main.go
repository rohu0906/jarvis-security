// Command server runs the Jarvis-style cybersecurity assistant backend.
// It exposes two protected endpoints (analyze-ioc, check-cve) that fan
// out to multiple threat intelligence providers concurrently, then use
// Claude to produce a plain-English verdict for a SOC analyst.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"jarvis-security/internal/auth"
	"jarvis-security/internal/cache"
	"jarvis-security/internal/claude"
	"jarvis-security/internal/config"
	"jarvis-security/internal/handlers"
	"jarvis-security/internal/intel"
	"jarvis-security/internal/middleware"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	keyStore, err := auth.LoadStore(cfg.APIKeysFile)
	if err != nil {
		log.Fatalf("failed to load API keys file %q: %v\n"+
			"Create it from api_keys.example.json before starting the server.", cfg.APIKeysFile, err)
	}

	var auditOut *os.File = os.Stdout
	if cfg.AuditLogPath != "" {
		f, err := os.OpenFile(cfg.AuditLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("failed to open audit log file %q: %v", cfg.AuditLogPath, err)
		}
		defer f.Close()
		auditOut = f
	}

	sharedCache := cache.New(cfg.CacheTTL)
	rateLimiter := middleware.NewRateLimiter(cfg.RateLimitPerMinute)

	// Threat intel clients. Each is constructed regardless of whether its
	// key is configured -- clients handle a missing key gracefully by
	// returning an Error result rather than the service failing to start.
	// This lets the service run in "degraded mode" with only a subset of
	// providers configured.
	nvdClient := intel.NewNVDClient(cfg.NVDAPIKey, cfg.HTTPTimeout)
	vtClient := intel.NewVirusTotalClient(cfg.VirusTotalKey, cfg.HTTPTimeout)
	abuseClient := intel.NewAbuseIPDBClient(cfg.AbuseIPDBKey, cfg.HTTPTimeout)
	shodanClient := intel.NewShodanClient(cfg.ShodanKey, cfg.HTTPTimeout)
	otxClient := intel.NewOTXClient(cfg.OTXKey, cfg.HTTPTimeout)

	claudeClient := claude.NewClient(cfg.AnthropicAPIKey, cfg.ClaudeModel, cfg.HTTPTimeout)

	analyzeHandler := handlers.AnalyzeIOC(handlers.AnalyzeDeps{
		NVD:            nvdClient,
		VT:             vtClient,
		AbuseIPDB:      abuseClient,
		Shodan:         shodanClient,
		OTX:            otxClient,
		Claude:         claudeClient,
		Cache:          sharedCache,
		RequestTimeout: cfg.HTTPTimeout * 2, // allow headroom for the Claude call after intel lookups
	})

	cveHandler := handlers.CheckCVE(handlers.CVEDeps{
		NVD:            nvdClient,
		Claude:         claudeClient,
		Cache:          sharedCache,
		RequestTimeout: cfg.HTTPTimeout * 2,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", handlers.Health)
	mux.Handle("POST /v1/analyze-ioc", middleware.RequireAPIKey(keyStore, "analyze-ioc")(analyzeHandler))
	mux.Handle("POST /v1/check-cve", middleware.RequireAPIKey(keyStore, "check-cve")(cveHandler))

	// Middleware chain, outermost first: every request is audited (even
	// rejected ones), then rate-limited, then the mux applies per-route
	// auth via the handlers registered above.
	var handler http.Handler = mux
	handler = rateLimiter.Limit(handler)
	handler = middleware.AuditLog(auditOut)(handler)

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Printf("jarvis-security listening on :%s", cfg.Port)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
