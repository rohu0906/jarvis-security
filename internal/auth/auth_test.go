package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeTempKeysFile(t *testing.T, records []keyRecord) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "api_keys.json")

	data, err := json.Marshal(records)
	if err != nil {
		t.Fatalf("marshal test fixture: %v", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("write test fixture: %v", err)
	}
	return path
}

func TestLoadStore_AuthenticateKnownKey(t *testing.T) {
	path := writeTempKeysFile(t, []keyRecord{
		{Key: "sk-test-analyst", Owner: "rox", Role: RoleAnalyst},
	})

	store, err := LoadStore(path)
	if err != nil {
		t.Fatalf("LoadStore failed: %v", err)
	}

	p, ok := store.Authenticate("sk-test-analyst")
	if !ok {
		t.Fatalf("expected known key to authenticate")
	}
	if p.Owner != "rox" || p.Role != RoleAnalyst {
		t.Errorf("unexpected principal: %+v", p)
	}
	if p.KeyFingerprint == "" || p.KeyFingerprint == "sk-test-analyst" {
		t.Errorf("fingerprint should be a non-reversible hash, got %q", p.KeyFingerprint)
	}
}

func TestLoadStore_RejectsUnknownKey(t *testing.T) {
	path := writeTempKeysFile(t, []keyRecord{
		{Key: "sk-test-analyst", Owner: "rox", Role: RoleAnalyst},
	})

	store, err := LoadStore(path)
	if err != nil {
		t.Fatalf("LoadStore failed: %v", err)
	}

	if _, ok := store.Authenticate("sk-does-not-exist"); ok {
		t.Errorf("expected unknown key to fail authentication")
	}
}

func TestAllowed_RBACRules(t *testing.T) {
	cases := []struct {
		role   Role
		action string
		want   bool
	}{
		{RoleAdmin, "analyze-ioc", true},
		{RoleAdmin, "admin", true},
		{RoleAnalyst, "analyze-ioc", true},
		{RoleAnalyst, "admin", false},
		{RoleReadOnly, "analyze-ioc", false},
		{RoleReadOnly, "health", true},
		{Role("nonexistent"), "analyze-ioc", false},
	}

	for _, tc := range cases {
		got := Allowed(tc.role, tc.action)
		if got != tc.want {
			t.Errorf("Allowed(%q, %q) = %v, want %v", tc.role, tc.action, got, tc.want)
		}
	}
}
