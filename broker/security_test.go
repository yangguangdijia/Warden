package broker

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
)

// M2: percent-encoded traversal and dangerous k8s subresources are refused.
func TestCheckPathEncodingAndSubresources(t *testing.T) {
	k8s := Scope{Namespaces: []string{"order"}, Methods: []string{"GET", "POST"}}
	cases := []struct {
		path string
		ok   bool
	}{
		{"/api/v1/namespaces/order/pods/web-1/log", true},
		{"/api/v1/namespaces/order/serviceaccounts/default", true},
		{"/api/v1/namespaces/order/pods/%2e%2e/%2e%2e/kube-system/pods", false},
		{"/api/v1/namespaces/order/%2E%2E/kube-system/pods", false},
		{"/api/v1/namespaces/order/pods/%252e%252e/x", false}, // double encoding
		{"/api/v1/namespaces/order/secr%65ts", false},
		{"/api/v1/namespaces/order/secrets/db", false},
		{"/api/v1/namespaces/order//secrets", false},
		{"/api/v1/namespaces/order/./secrets", false},
		{"/api/v1/namespaces/order/serviceaccounts/default/token", false},
		{"/api/v1/namespaces/order/serviceaccounts/default/%74oken", false},
		{"/api/v1/namespaces/order/pods/web-1/exec", false},
		{"/api/v1/namespaces/order/pods%2Fweb-1%2Fexec", false},
		{"/api/v1/namespaces/order/pods/web-1/attach", false},
		{"/api/v1/namespaces/order/pods/web-1/portforward", false},
		{"/api/v1/namespaces/order/pods/web-1/proxy", false},
		{"/api/v1/namespaces/order/services/web:80/proxy/admin", false},
		{"/api/v1/namespaces/order/pods?x=1", false},
		{"/api/v1/namespaces/order/pods%3Fwatch=1", false},
		{"/api/v1/namespaces/order/pods/%zz", false}, // invalid escape
		{"/api/v1/namespaces/order/pods/a%00b", false},
	}
	for _, c := range cases {
		err := checkPath("k8s", k8s, "GET", c.path)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.path, err, c.ok)
		}
	}
	if err := checkPath("prometheus", Scope{Methods: []string{"GET"}}, "GET", "/api/v1/%71uery"); err != nil {
		t.Errorf("encoded prometheus query path should decode to an allowed path: %v", err)
	}
	if err := checkPath("git", Scope{Repos: []string{"org/repo"}, Methods: []string{"GET"}}, "GET", "/repos/org/repo/%2e%2e/%2e%2e/repos/org/other"); err == nil {
		t.Error("encoded git traversal allowed")
	}
}

// H5: the credential reaches git through GIT_CONFIG_* env, never argv, and git honours it.
func TestGitEnvCarriesCredential(t *testing.T) {
	const secret = "ghp_supersecrettoken123"
	enc := basic("x-access-token", secret)
	env := gitEnv(t.TempDir(), secret)
	for _, want := range []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + enc} {
		if !slices.Contains(env, want) {
			t.Fatalf("env missing %q: %v", want, env)
		}
	}
	if e := gitEnv(t.TempDir(), ""); slices.ContainsFunc(e, func(s string) bool { return strings.HasPrefix(s, "GIT_CONFIG_") }) {
		t.Fatalf("no secret must mean no extraHeader: %v", e)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	cmd := exec.Command("git", "config", "--get", "http.extraHeader")
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "Authorization: Basic "+enc {
		t.Fatalf("git did not read header from env: %q %v", out, err)
	}
	for _, a := range cmd.Args {
		if strings.Contains(a, secret) || strings.Contains(a, enc) {
			t.Fatalf("secret leaked into argv: %v", cmd.Args)
		}
	}
}

func TestSanitizeRedactsBasicForm(t *testing.T) {
	const secret = "tok-123456"
	enc := basic("x-access-token", secret)
	out := sanitize("fatal: header Authorization: Basic "+enc+" raw="+secret, secret, enc, "")
	if strings.Contains(out, secret) || strings.Contains(out, enc) {
		t.Fatalf("not redacted: %s", out)
	}
	if len(sanitize(strings.Repeat("x", 5000))) != 2000 {
		t.Fatal("not truncated")
	}
}

// M1: lease scope is the intersection of request and grant target scope.
func TestNarrowScope(t *testing.T) {
	grant := charter.Scope{Namespaces: []string{"order", "payment"}, Repos: []string{"org/repo"}}
	got, err := narrowScope(Scope{Namespaces: []string{"order", "kube-system"}, Repos: []string{"*"}, Methods: []string{"GET"}}, grant)
	if err != nil || !slices.Equal(got.Namespaces, []string{"order"}) || !slices.Equal(got.Repos, []string{"org/repo"}) || !slices.Equal(got.Methods, []string{"GET"}) {
		t.Fatalf("got %+v %v", got, err)
	}
	got, _ = narrowScope(Scope{Namespaces: []string{"*"}, Methods: []string{"GET"}}, charter.Scope{})
	if len(got.Namespaces) != 0 || scopeUsable("k8s", got) == nil {
		t.Fatalf("empty grant scope must yield an unusable lease: %+v", got)
	}
	if _, err := narrowScope(Scope{Methods: []string{"CONNECT"}}, grant); err == nil {
		t.Fatal("bad method accepted")
	}
	if scopeUsable("prometheus", Scope{Methods: []string{"GET"}}) != nil {
		t.Fatal("prometheus lease needs no namespace")
	}
}

func TestTaskAuthzCheckFailsClosed(t *testing.T) {
	future := time.Now().Add(time.Hour)
	ok := taskAuthz{TaskFound: true, TaskStatus: "running", GrantID: "g", GrantStatus: "active", GrantLive: true, GrantExpiresAt: &future}
	if err := ok.check(); err != nil {
		t.Fatalf("valid authz rejected: %v", err)
	}
	stop := "incident"
	for name, mut := range map[string]func(*taskAuthz){
		"estop":          func(a *taskAuthz) { a.EStop = &stop },
		"no task":        func(a *taskAuthz) { a.TaskFound = false },
		"empty status":   func(a *taskAuthz) { a.TaskStatus = "" },
		"completed":      func(a *taskAuthz) { a.TaskStatus = "completed" },
		"stopped":        func(a *taskAuthz) { a.TaskStatus = "stopped" },
		"needs_human":    func(a *taskAuthz) { a.TaskStatus = "needs_human" },
		"no grant":       func(a *taskAuthz) { a.GrantID = "" },
		"revoked flag":   func(a *taskAuthz) { a.GrantRevoked = true },
		"revoked status": func(a *taskAuthz) { a.GrantStatus = "revoked" },
		"consumed":       func(a *taskAuthz) { a.GrantStatus = "consumed" },
		"expired status": func(a *taskAuthz) { a.GrantStatus = "expired" },
		"unknown status": func(a *taskAuthz) { a.GrantStatus = "" },
		"expired time":   func(a *taskAuthz) { a.GrantLive = false },
	} {
		a := ok
		mut(&a)
		if a.check() == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}
