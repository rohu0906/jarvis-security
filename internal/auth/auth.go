// Package auth implements API-key authentication and role-based access
// control (RBAC) for the service. Keys are never logged in full; only a
// short fingerprint is used in audit records.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// Role names used throughout the service. Keep this list small and explicit
// rather than free-form strings, so typos fail at compile time via the
// switch statements that consume Role.
type Role string

const (
	RoleAdmin    Role = "admin"    // full access: analyze, check-cve, admin endpoints
	RoleAnalyst  Role = "analyst"  // can run analyze-ioc and check-cve
	RoleReadOnly Role = "readonly" // can only read cached results / health
)

// Principal represents the authenticated caller for a single request.
type Principal struct {
	Owner string
	Role  Role
	// KeyFingerprint is a short, non-reversible identifier for the API key,
	// safe to include in audit logs.
	KeyFingerprint string
}

// keyRecord is the on-disk shape for one entry in the API keys file.
type keyRecord struct {
	Key   string `json:"key"`
	Owner string `json:"owner"`
	Role  Role   `json:"role"`
}

// Store holds the loaded API-key -> Principal mapping in memory.
// It is safe for concurrent use.
type Store struct {
	mu   sync.RWMutex
	keys map[string]Principal
}

// LoadStore reads the API keys JSON file and builds a Store.
// Expected file format:
//
//	[
//	  {"key": "sk-analyst-...", "owner": "rox", "role": "analyst"},
//	  {"key": "sk-admin-...",   "owner": "rox-admin", "role": "admin"}
//	]
func LoadStore(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading api keys file %q: %w", path, err)
	}

	var records []keyRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("parsing api keys file %q: %w", path, err)
	}

	s := &Store{keys: make(map[string]Principal, len(records))}
	for _, r := range records {
		if r.Key == "" || r.Role == "" {
			return nil, fmt.Errorf("api keys file %q: entry for owner %q missing key or role", path, r.Owner)
		}
		s.keys[r.Key] = Principal{
			Owner:          r.Owner,
			Role:           r.Role,
			KeyFingerprint: Fingerprint(r.Key),
		}
	}
	return s, nil
}

// Authenticate looks up a raw API key and returns the matching Principal.
// The second return value is false if the key is unknown.
func (s *Store) Authenticate(rawKey string) (Principal, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.keys[rawKey]
	return p, ok
}

// Fingerprint returns a short, non-reversible identifier for a raw API key,
// suitable for audit logs. We never log or store the raw key itself.
func Fingerprint(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])[:12]
}

// Allowed reports whether a role is permitted to perform action.
// This is intentionally a flat allow-list rather than a hierarchy, so
// adding a new role can't accidentally inherit permissions it shouldn't.
func Allowed(role Role, action string) bool {
	permissions := map[Role]map[string]bool{
		RoleAdmin: {
			"analyze-ioc": true,
			"check-cve":   true,
			"admin":       true,
		},
		RoleAnalyst: {
			"analyze-ioc": true,
			"check-cve":   true,
		},
		RoleReadOnly: {
			"health": true,
		},
	}
	roleMap, ok := permissions[role]
	if !ok {
		return false
	}
	return roleMap[action]
}
