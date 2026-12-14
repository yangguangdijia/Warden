package modelgw

import (
	"net/url"
	"strings"
	"testing"
)

func TestPresetsComplete(t *testing.T) {
	want := []string{"openai", "anthropic", "gemini", "azure", "deepseek", "dashscope", "zhipu", "moonshot", "doubao", "minimax", "baichuan", "lingyiwanwu", "siliconflow", "openrouter", "xai", "mistral", "groq", "vllm", "lmstudio", "ollama"}
	ps := Presets()
	byID := map[string]Preset{}
	protocols := map[string]bool{}
	for _, p := range ps {
		if _, dup := byID[p.ID]; dup || p.ID == "" || p.Name == "" {
			t.Fatalf("bad id/name: %+v", p)
		}
		byID[p.ID] = p
		protocols[p.Protocol] = true
		if !KnownProtocol(p.Protocol) || p.Protocol == "" {
			t.Fatalf("%s: protocol %q", p.ID, p.Protocol)
		}
		if len(p.Models) == 0 {
			t.Fatalf("%s: no model examples", p.ID)
		}
		if d, err := url.Parse(p.DocsURL); err != nil || d.Scheme != "https" || d.Host == "" {
			t.Fatalf("%s: docs %q", p.ID, p.DocsURL)
		}
		local := strings.Contains(p.BaseURL, "localhost")
		if p.RequiresKey == local || (!local && !strings.HasPrefix(p.BaseURL, "https://")) {
			t.Fatalf("%s: requiresKey/baseURL mismatch", p.ID)
		}
		for _, m := range p.Models {
			cfg := Provider{Name: p.ID, Protocol: p.Protocol, BaseURL: p.BaseURL, APIVersion: p.APIVersion, Model: m, Tier: "medium"}
			if p.Protocol == ProtocolAzure {
				cfg.Deployment = m
			}
			if _, err := ValidateProvider(cfg); err != nil {
				t.Fatalf("%s/%s does not validate: %v", p.ID, m, err)
			}
		}
	}
	for _, id := range want {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing preset %s", id)
		}
	}
	for _, proto := range Protocols {
		if !protocols[proto] {
			t.Fatalf("no preset for protocol %s", proto)
		}
	}
	ps[0].Models[0] = "mutated"
	if Presets()[0].Models[0] == "mutated" {
		t.Fatal("Presets exposes internal slice")
	}
}
