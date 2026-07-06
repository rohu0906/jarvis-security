package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"jarvis-security/internal/cache"
	"jarvis-security/internal/claude"
	"jarvis-security/internal/intel"
)

// CVEDeps bundles dependencies for the check-cve handler.
type CVEDeps struct {
	NVD            *intel.NVDClient
	Claude         *claude.Client
	Cache          *cache.Cache
	RequestTimeout time.Duration
}

type cveRequest struct {
	CVEID   string `json:"cve_id,omitempty"`
	Keyword string `json:"keyword,omitempty"` // e.g. "apache 2.4.49"
}

type cveResponse struct {
	Query        string       `json:"query"`
	Cached       bool         `json:"cached"`
	Result       intel.Result `json:"result"`
	Verdict      string       `json:"verdict,omitempty"`
	VerdictError string       `json:"verdict_error,omitempty"`
}

// CheckCVE handles POST /v1/check-cve. Accepts either a specific CVE ID
// or a free-text keyword (typically a product + version) to search for.
func CheckCVE(deps CVEDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req cveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if req.CVEID == "" && req.Keyword == "" {
			writeError(w, http.StatusBadRequest, "either 'cve_id' or 'keyword' is required")
			return
		}

		query := req.CVEID
		if query == "" {
			query = req.Keyword
		}

		cacheKey := "cve:" + query
		if cached, ok := deps.Cache.Get(cacheKey); ok {
			resp := cached.(cveResponse)
			resp.Cached = true
			writeJSON(w, http.StatusOK, resp)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), deps.RequestTimeout)
		defer cancel()

		var result intel.Result
		if req.CVEID != "" {
			result = deps.NVD.GetByCVE(ctx, req.CVEID)
		} else {
			result = deps.NVD.SearchByKeyword(ctx, req.Keyword)
		}

		resp := cveResponse{Query: query, Result: result}

		if deps.Claude != nil {
			verdict, _, err := deps.Claude.Summarize(ctx, fmt.Sprintf("CVE lookup: %s", query), []intel.Result{result})
			if err != nil {
				resp.VerdictError = err.Error()
			} else {
				resp.Verdict = verdict
			}
		}

		deps.Cache.Set(cacheKey, resp)
		writeJSON(w, http.StatusOK, resp)
	}
}
