package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"jarvis-security/internal/cache"
	"jarvis-security/internal/claude"
	"jarvis-security/internal/intel"
)

// AnalyzeDeps bundles everything the analyze-ioc handler needs. Grouping
// dependencies like this (rather than globals) keeps the handler
// testable and makes every external call site explicit.
type AnalyzeDeps struct {
	NVD            *intel.NVDClient
	VT             *intel.VirusTotalClient
	AbuseIPDB      *intel.AbuseIPDBClient
	Shodan         *intel.ShodanClient
	OTX            *intel.OTXClient
	Claude         *claude.Client
	Cache          *cache.Cache
	RequestTimeout time.Duration
}

type analyzeRequest struct {
	IOC  string `json:"ioc"`
	Type string `json:"type"` // "ip", "domain", "hash", "url"
}

type analyzeResponse struct {
	IOC           string         `json:"ioc"`
	Type          string         `json:"type"`
	Cached        bool           `json:"cached"`
	Results       []intel.Result `json:"results"`
	Verdict       string         `json:"verdict,omitempty"`
	VerdictError  string         `json:"verdict_error,omitempty"`
	FlaggedFields []string       `json:"flagged_fields,omitempty"`
}

// AnalyzeIOC handles POST /v1/analyze-ioc. It fans out to every
// configured threat intel source concurrently via goroutines, waits for
// all of them (each individually bounded by RequestTimeout), then asks
// Claude to summarize the combined findings into a verdict.
func AnalyzeIOC(deps AnalyzeDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req analyzeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if req.IOC == "" || req.Type == "" {
			writeError(w, http.StatusBadRequest, "both 'ioc' and 'type' are required")
			return
		}
		iocType := intel.IOCType(req.Type)

		cacheKey := fmt.Sprintf("ioc:%s:%s", iocType, req.IOC)
		if cached, ok := deps.Cache.Get(cacheKey); ok {
			resp := cached.(analyzeResponse)
			resp.Cached = true
			writeJSON(w, http.StatusOK, resp)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), deps.RequestTimeout)
		defer cancel()

		results := fanOutLookups(ctx, deps, iocType, req.IOC)

		resp := analyzeResponse{IOC: req.IOC, Type: req.Type, Results: results}

		if deps.Claude != nil {
			verdict, flagged, err := deps.Claude.Summarize(ctx, fmt.Sprintf("%s indicator: %s", req.Type, req.IOC), results)
			if err != nil {
				resp.VerdictError = err.Error()
			} else {
				resp.Verdict = verdict
				resp.FlaggedFields = flagged
			}
		}

		deps.Cache.Set(cacheKey, resp)
		writeJSON(w, http.StatusOK, resp)
	}
}

// fanOutLookups queries every provider relevant to iocType concurrently.
// Each provider runs in its own goroutine; a WaitGroup blocks until all
// have either returned or been cut off by the shared context deadline.
// One provider failing or timing out never blocks or drops the others.
func fanOutLookups(ctx context.Context, deps AnalyzeDeps, iocType intel.IOCType, ioc string) []intel.Result {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []intel.Result
	)

	add := func(r intel.Result) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, r)
	}

	// VirusTotal supports all four IOC types.
	if deps.VT != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			add(deps.VT.Check(ctx, iocType, ioc))
		}()
	}

	// AbuseIPDB and Shodan are IP-specific.
	if iocType == intel.IOCTypeIP {
		if deps.AbuseIPDB != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				add(deps.AbuseIPDB.CheckIP(ctx, ioc))
			}()
		}
		if deps.Shodan != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				add(deps.Shodan.HostInfo(ctx, ioc))
			}()
		}
	}

	// OTX supports ip, domain, hash, url.
	if deps.OTX != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			add(deps.OTX.GetIndicator(ctx, iocType, ioc))
		}()
	}

	wg.Wait()
	return results
}
