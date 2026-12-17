package envdisc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
)

// The three built-in direct sources. Each only declares the read paths it needs; the
// broker refuses everything else (Secrets are never on any list).

var (
	nsPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$`)
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$`)
	k8sReadPath = regexp.MustCompile(`^/api/v1/namespaces$|^/api/v1/namespaces/[a-z0-9\-]+/services$|^/apis/apps/v1/namespaces/[a-z0-9\-]+/(deployments|statefulsets|daemonsets)$|^/apis/networking\.k8s\.io/v1/namespaces/[a-z0-9\-]+/ingresses$`)
)

func init() {
	Register(k8sSource{})
	Register(promSource{})
	Register(gitSource{})
	Register(xingshuSource{})
}

func validNamespaces(ns []string) error {
	for _, n := range ns {
		if n != "*" && !nsPattern.MatchString(n) {
			return fmt.Errorf("命名空间 %q 无效", n)
		}
	}
	return nil
}

type k8sSource struct{}

func (k8sSource) Kind() string  { return "k8s" }
func (k8sSource) Label() string { return "Kubernetes" }
func (k8sSource) ValidateScope(s Scope) error {
	if len(s.Namespaces) == 0 {
		return errors.New("请填写扫描范围：命名空间（或 * 表示凭据可见的全部命名空间）")
	}
	return validNamespaces(s.Namespaces)
}
func (k8sSource) ReadPath(p string) bool { return k8sReadPath.MatchString(p) }
func (k8sSource) Discover(ctx context.Context, f Fetcher, c Conn) Result {
	cluster, _ := c.Config["clusterName"].(string)
	if cluster == "" {
		cluster = c.Name
	}
	return DiscoverK8s(ctx, f.Get, cluster, c.Scope.Namespaces)
}

type promSource struct{}

func (promSource) Kind() string                { return "prometheus" }
func (promSource) Label() string               { return "Prometheus" }
func (promSource) ValidateScope(s Scope) error { return validNamespaces(s.Namespaces) }
func (promSource) ReadPath(p string) bool      { return p == "/api/v1/targets" || p == "/api/v1/rules" }
func (promSource) Discover(ctx context.Context, f Fetcher, _ Conn) Result {
	return DiscoverPrometheus(ctx, f.Get)
}

type gitSource struct{}

func (gitSource) Kind() string  { return "git" }
func (gitSource) Label() string { return "Git 仓库" }
func (gitSource) ValidateScope(s Scope) error {
	if len(s.Repos) == 0 {
		return errors.New("请填写扫描范围：仓库列表")
	}
	for _, r := range s.Repos {
		if !repoPattern.MatchString(r) || r != cleanRepo(r) {
			return fmt.Errorf("仓库 %q 无效，应为 组织/仓库", r)
		}
	}
	return nil
}
func cleanRepo(r string) string {
	if r == "." || r == ".." || regexp.MustCompile(`(^|/)\.\.?(/|$)`).MatchString(r) {
		return ""
	}
	return r
}
func (gitSource) ReadPath(string) bool { return false }
func (gitSource) Discover(ctx context.Context, f Fetcher, c Conn) Result {
	res := Result{Kind: "git", Scope: map[string]any{"repos": c.Scope.Repos}}
	for _, repo := range c.Scope.Repos {
		dir, cleanup, err := f.Checkout(ctx, repo)
		if err != nil {
			res.errf("%v", err)
			continue
		}
		part := DiscoverGitDir(dir, repo)
		cleanup()
		res.Resources = append(res.Resources, part.Resources...)
		res.Relations = append(res.Relations, part.Relations...)
		res.Errors = append(res.Errors, part.Errors...)
	}
	return res
}
