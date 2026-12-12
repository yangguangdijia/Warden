package main

import (
	"testing"
)

func TestIMConfig(t *testing.T) {
	valid := map[string]string{"WARDEN_IM_ENABLED": "true", "WARDEN_IM_APP_ID": "app", "WARDEN_IM_APP_SECRET": "secret", "WARDEN_IM_TENANT": "tenant", "WARDEN_IM_ORIGIN": "https://example.com"}
	tests := []struct {
		name, key, value       string
		wantEnabled, wantError bool
	}{
		{"enabled", "", "", true, false},
		{"default disabled", "WARDEN_IM_ENABLED", "", false, false},
		{"explicit disabled", "WARDEN_IM_ENABLED", "false", false, false},
		{"bad flag", "WARDEN_IM_ENABLED", "yes", false, true},
		{"missing secret", "WARDEN_IM_APP_SECRET", "", false, true},
		{"missing tenant", "WARDEN_IM_TENANT", "", false, true},
		{"http origin", "WARDEN_IM_ORIGIN", "http://example.com", false, true},
		{"origin path", "WARDEN_IM_ORIGIN", "https://example.com/", false, true},
		{"origin credentials", "WARDEN_IM_ORIGIN", "https://user@example.com", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := make(map[string]string)
			for k, v := range valid {
				vars[k] = v
			}
			if tt.key != "" {
				vars[tt.key] = tt.value
			}
			c, err := loadIMConfig(func(k string) string { return vars[k] })
			if (err != nil) != tt.wantError || c.enabled != tt.wantEnabled {
				t.Fatalf("enabled=%v error=%v", c.enabled, err)
			}
		})
	}
}
