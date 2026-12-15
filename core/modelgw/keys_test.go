package modelgw

import "testing"

func TestIsPrivateBaseURL(t *testing.T) {
	cases := map[string]bool{
		"http://localhost:8000/v1":                    true,
		"http://LOCALHOST:1234/v1":                    true,
		"http://127.0.0.1:8000/v1":                    true,
		"http://127.10.0.3/v1":                        true,
		"http://[::1]:8000/v1":                        true,
		"http://10.2.3.4:8000/v1":                     true,
		"http://172.16.0.1/v1":                        true,
		"http://172.31.255.255/v1":                    true,
		"http://192.168.1.20:1234/v1":                 true,
		"http://vllm.ai.svc:8000/v1":                  true,
		"http://vllm.ai.svc.cluster.local:8000/v1":    true,
		"https://api.openai.com/v1":                   false,
		"http://172.32.0.1/v1":                        false,
		"http://8.8.8.8/v1":                           false,
		"http://11.0.0.1/v1":                          false,
		"https://localhost.example.com/v1":            false,
		"https://evil.com/svc":                        false,
		"https://svc.example.com/v1":                  false,
		"not a url":                                   false,
		"":                                            false,
		"http://192.168.1.20.nip.io/v1":               false,
		"https://cluster.local.attacker.example.com/": false,
	}
	for raw, want := range cases {
		if got := IsPrivateBaseURL(raw); got != want {
			t.Errorf("%q: got %v want %v", raw, got, want)
		}
	}
}

func TestKeyRequiredFor(t *testing.T) {
	cases := []struct {
		p    Provider
		want bool
	}{
		{Provider{Protocol: "openai", BaseURL: "https://api.openai.com/v1"}, true},
		{Provider{BaseURL: "http://localhost:8000/v1"}, false},
		{Provider{Protocol: "openai", BaseURL: "http://192.168.0.9:1234/v1"}, false},
		{Provider{Protocol: "ollama", BaseURL: "https://ollama.example.com"}, false},
		{Provider{Protocol: "anthropic", BaseURL: "http://localhost:8000/v1"}, true},
		{Provider{Protocol: "azure", BaseURL: "http://10.0.0.1"}, true},
	}
	for _, c := range cases {
		if got := KeyRequiredFor(c.p); got != c.want {
			t.Errorf("%+v: got %v want %v", c.p, got, c.want)
		}
	}
}

func TestKeyReusable(t *testing.T) {
	saved := Provider{Name: "p", Protocol: "openai", BaseURL: "https://api.example.com/v1/", APIKey: "sk-x"}
	cases := []struct {
		next Provider
		want bool
	}{
		{Provider{Name: "p", BaseURL: "https://api.example.com/v1"}, true},
		{Provider{Name: "p", Protocol: "OpenAI", BaseURL: "https://api.example.com/v1/"}, true},
		{Provider{Name: "p", BaseURL: "https://other.example.com/v1"}, false},
		{Provider{Name: "p", Protocol: "anthropic", BaseURL: "https://api.example.com/v1"}, false},
		{Provider{Name: "p", Protocol: "ollama", BaseURL: "https://api.example.com/v1"}, false},
	}
	for _, c := range cases {
		if got := KeyReusable(saved, c.next); got != c.want {
			t.Errorf("%+v: got %v want %v", c.next, got, c.want)
		}
	}
	ollama := Provider{Name: "o", Protocol: "ollama", BaseURL: "http://localhost:11434", APIKey: "tok"}
	if KeyReusable(ollama, Provider{Name: "o", Protocol: "ollama", BaseURL: "http://localhost:11434"}) {
		t.Error("ollama must never inherit a saved key")
	}
	if KeyReusable(Provider{Name: "p", BaseURL: "https://api.example.com/v1"}, Provider{Name: "p", BaseURL: "https://api.example.com/v1"}) {
		t.Error("nothing to reuse without a saved key")
	}
}
