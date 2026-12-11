package modelgw

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestSnapshotEncryption(t *testing.T) {
	t.Setenv("WARDEN_MODEL_CONFIG_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	s := configSnapshot{Version: "db-1", Providers: []Provider{{Name: "p", BaseURL: "https://example.com/v1", Model: "m", Tier: "small", APIKey: "secret"}}}
	b, err := encodeSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("secret")) {
		t.Fatal("plaintext key")
	}
	if !json.Valid(b) {
		t.Fatal("encrypted value is not JSON")
	}
	got, err := decodeSnapshot(1, b)
	if err != nil || got.Providers[0].APIKey != "secret" {
		t.Fatalf("roundtrip failed: %v", err)
	}
	b[len(b)-1] ^= 1
	if _, err = decodeSnapshot(1, b); err == nil {
		t.Fatal("tampering accepted")
	}
}
func TestValidationAndRedaction(t *testing.T) {
	p := Provider{Name: "x", BaseURL: "https://example.com/v1", Model: "m", Tier: "small", APIKey: "secret"}
	if _, err := validateProviders([]Provider{p, p}); err == nil {
		t.Fatal("duplicate accepted")
	}
	p.BaseURL = "https://u:secret@example.com"
	if _, err := validateProviders([]Provider{p}); err == nil {
		t.Fatal("URL credentials accepted")
	}
	p.BaseURL = "https://example.com"
	g := New(nil, []Provider{p})
	_, out := g.Config()
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "secret") {
		t.Fatal("key disclosed")
	}
}

func TestEnvironmentSnapshotVersionAndOffline(t *testing.T) {
	t.Setenv("WARDEN_MODEL_CONFIG_KEY", "")
	original := configSnapshot{Version: initialVersion(nil)}
	b, err := encodeSnapshot(original)
	if err != nil || string(b) != "[]" {
		t.Fatalf("empty providers: %s %v", b, err)
	}
	decoded, err := decodeSnapshot(0, b)
	if err != nil || decoded.Version != original.Version {
		t.Fatalf("environment snapshot version mismatch: %v", err)
	}
	if v, err := snapshotVersion(decoded); err != nil || v != 0 {
		t.Fatalf("environment version: %d %v", v, err)
	}
	g := New(nil, nil)
	if _, err := g.OfflineForTask(context.Background(), "task"); err == nil {
		t.Fatal("expected database error")
	}
	if _, err := g.OfflineForTask(context.Background(), ""); err == nil {
		t.Fatal("expected task ID error")
	}
}
