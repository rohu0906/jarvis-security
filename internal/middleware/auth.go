package middleware

import (
	"context"
	"encoding/json"
	"net/http"

	"jarvis-security/internal/auth"
)

// contextKey avoids collisions with other packages' context keys.
type contextKey string

const principalContextKey contextKey = "principal"

// PrincipalFromContext retrieves the authenticated caller set by
// RequireAPIKey. Handlers should always call this rather than
// re-parsing the Authorization header.
func PrincipalFromContext(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalContextKey).(auth.Principal)
	return p, ok
}

// RequireAPIKey authenticates the caller via the "X-API-Key" header and
// enforces that their role is allowed to perform the given action. On
// success it attaches the resolved auth.Principal to the request context.
func RequireAPIKey(store *auth.Store, action string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawKey := r.Header.Get("X-API-Key")
			if rawKey == "" {
				writeJSONError(w, http.StatusUnauthorized, "missing X-API-Key header")
				return
			}

			principal, ok := store.Authenticate(rawKey)
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "invalid API key")
				return
			}

			if !auth.Allowed(principal.Role, action) {
				writeJSONError(w, http.StatusForbidden, "role does not permit this action")
				return
			}

			ctx := context.WithValue(r.Context(), principalContextKey, principal)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
