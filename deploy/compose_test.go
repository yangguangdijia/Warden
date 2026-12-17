package deploy

import (
	"os"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMem0ComposeIsolation(t *testing.T) {
	data, err := os.ReadFile("compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Image       string            `yaml:"image"`
			Profiles    []string          `yaml:"profiles"`
			Networks    []string          `yaml:"networks"`
			Environment map[string]string `yaml:"environment"`
			Ports       []any             `yaml:"ports"`
		} `yaml:"services"`
		Networks map[string]struct {
			Internal bool `yaml:"internal"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatal(err)
	}
	service, ok := compose.Services["mem0"]
	if !ok {
		t.Fatal("missing mem0 service")
	}
	if service.Image != "${MEM0_IMAGE:-warden/mem0-sidecar:unconfigured}" {
		t.Errorf("unexpected image: %q", service.Image)
	}
	if !reflect.DeepEqual(service.Profiles, []string{"mem0"}) || !reflect.DeepEqual(service.Networks, []string{"control"}) || !compose.Networks["control"].Internal || len(service.Ports) != 0 {
		t.Errorf("mem0 must be opt-in, unexposed and on the internal control network only: %+v", service)
	}
	for key, want := range map[string]string{"MEM0_TELEMETRY": "false", "ANONYMIZED_TELEMETRY": "false", "DO_NOT_TRACK": "1", "POSTHOG_DISABLED": "true", "OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": ""} {
		if got, ok := service.Environment[key]; !ok || got != want {
			t.Errorf("%s = %q (present %v), want %q", key, got, ok, want)
		}
	}
}
