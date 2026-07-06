package middleware

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"

	"jarvis-security/internal/auth"
)

// auditRecord is one structured audit log line. Keeping this as an
// explicit struct (rather than free-form log.Printf) makes the audit
// trail machine-parseable, which matters for SOC/SIEM ingestion later.
type auditRecord struct {
	Timestamp      string `json:"timestamp"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	RemoteAddr     string `json:"remote_addr"`
	StatusCode     int    `json:"status_code"`
	DurationMillis int64  `json:"duration_ms"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	Owner          string `json:"owner,omitempty"`
}

// statusRecorder wraps http.ResponseWriter to capture the status code,
// since the standard library doesn't expose it after the fact.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// AuditLog wraps every request, timing it and recording the outcome.
// It must be mounted OUTSIDE (before) RequireAPIKey in the chain so it
// still logs unauthenticated/rejected requests -- those matter most for
// security monitoring.
func AuditLog(out io.Writer) func(http.Handler) http.Handler {
	logger := log.New(out, "", 0)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

			next.ServeHTTP(rec, r)

			entry := auditRecord{
				Timestamp:      start.UTC().Format(time.RFC3339),
				Method:         r.Method,
				Path:           r.URL.Path,
				RemoteAddr:     r.RemoteAddr,
				StatusCode:     rec.status,
				DurationMillis: time.Since(start).Milliseconds(),
			}

			if p, ok := PrincipalFromContext(r.Context()); ok {
				entry.KeyFingerprint = p.KeyFingerprint
				entry.Owner = p.Owner
			} else if rawKey := r.Header.Get("X-API-Key"); rawKey != "" {
				// Auth failed downstream, but we can still fingerprint the
				// attempted key for audit purposes without ever logging it raw.
				entry.KeyFingerprint = auth.Fingerprint(rawKey)
			}

			line, err := json.Marshal(entry)
			if err != nil {
				logger.Printf(`{"audit_marshal_error":%q}`, err.Error())
				return
			}
			logger.Println(string(line))
		})
	}
}
