package redact

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	for _, in := range []string{
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
		"password=hunter2hunter2",
		"token: ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	} {
		out, changed := String(in)
		if !changed || strings.Contains(out, "hunter2") || strings.Contains(out, "abcdefghijklmnopqrstuvwxyz") || strings.Contains(out, "dozjgNry") {
			t.Errorf("not redacted: %q -> %q", in, out)
		}
	}
	if out, changed := String("pod order-api restarted 3 times"); changed || out != "pod order-api restarted 3 times" {
		t.Errorf("benign text changed: %q", out)
	}
}

func TestJSON(t *testing.T) {
	v, changed := JSON(map[string]any{"password": "x1234567", "nested": []any{map[string]any{"msg": "password=abcdefgh"}}, "n": 3})
	s := strings.Join([]string{v.(map[string]any)["password"].(string)}, "")
	if !changed || strings.Contains(s, "x1234567") {
		t.Fatalf("not redacted: %v", v)
	}
}
