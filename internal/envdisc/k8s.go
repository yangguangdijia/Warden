package envdisc

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

type k8sMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
	UID       string            `json:"uid"`
}

type k8sEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type k8sContainer struct {
	Name  string   `json:"name"`
	Image string   `json:"image"`
	Env   []k8sEnv `json:"env"`
}

type k8sWorkload struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		Replicas *int `json:"replicas"`
		Template struct {
			Metadata k8sMeta `json:"metadata"`
			Spec     struct {
				Containers []k8sContainer `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

type k8sService struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		Type      string            `json:"type"`
		ClusterIP string            `json:"clusterIP"`
		Selector  map[string]string `json:"selector"`
		Ports     []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Name     string `json:"name"`
		} `json:"ports"`
	} `json:"spec"`
}

type k8sIngress struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		IngressClassName string `json:"ingressClassName"`
		DefaultBackend   *struct {
			Service *struct {
				Name string `json:"name"`
			} `json:"service"`
		} `json:"defaultBackend"`
		Rules []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Path    string `json:"path"`
					Backend struct {
						Service *struct {
							Name string `json:"name"`
						} `json:"service"`
					} `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

type list[T any] struct {
	Items []T `json:"items"`
}

var nsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$`)

// K8sExternalID builds the external id of a namespaced object.
func K8sExternalID(ns, kind, name string) string {
	if kind == "namespace" {
		return "ns/" + ns
	}
	return "ns/" + ns + "/" + kind + "/" + name
}

// DiscoverK8s lists namespaces, workloads, services and ingresses inside scope (namespace
// names; "*" = every namespace the credential can list). Only GET requests are issued and
// Secrets are never read.
func DiscoverK8s(ctx context.Context, get Getter, cluster string, scope []string) Result {
	res := Result{Kind: "k8s", Scope: map[string]any{"namespaces": scope}}
	clusterRef := Ref{ExternalID: "cluster"}
	res.add(Resource{Type: TypeCluster, Name: cluster, ExternalID: "cluster", Attributes: map[string]any{}})
	var namespaces []string
	if slices.Contains(scope, "*") {
		var nl list[struct {
			Metadata k8sMeta `json:"metadata"`
		}]
		if err := getJSON(ctx, get, "/api/v1/namespaces", "", &nl); err != nil {
			res.errf("列出命名空间失败：%v", err)
		}
		for _, n := range nl.Items {
			namespaces = append(namespaces, n.Metadata.Name)
		}
	} else {
		for _, ns := range scope {
			if nsName.MatchString(ns) {
				namespaces = append(namespaces, ns)
			}
		}
	}
	sort.Strings(namespaces)
	for _, ns := range namespaces {
		if ctx.Err() != nil {
			res.errf("扫描被中断")
			break
		}
		nsRef := Ref{ExternalID: K8sExternalID(ns, "namespace", "")}
		res.add(Resource{Type: TypeNamespace, Name: ns, Namespace: ns, ExternalID: nsRef.ExternalID, Attributes: map[string]any{}})
		res.rel(nsRef, clusterRef, RelRunsIn, false, "")
		discoverNamespace(ctx, get, ns, nsRef, &res)
	}
	for i := range res.Resources {
		res.Resources[i].Cluster = cluster
	}
	return res
}

type wl struct {
	ref    Ref
	labels map[string]string
	envs   []k8sEnv
	name   string
}

func discoverNamespace(ctx context.Context, get Getter, ns string, nsRef Ref, res *Result) {
	var workloads []wl
	for _, kind := range []string{"deployments", "statefulsets", "daemonsets"} {
		var l list[k8sWorkload]
		if err := getJSON(ctx, get, fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s", ns, kind), "", &l); err != nil {
			res.errf("命名空间 %s 读取 %s 失败：%v", ns, kind, err)
			continue
		}
		singular := strings.TrimSuffix(kind, "s")
		for _, w := range l.Items {
			var images []string
			var envs []k8sEnv
			for _, c := range w.Spec.Template.Spec.Containers {
				images = append(images, c.Image)
				envs = append(envs, c.Env...)
			}
			attrs := map[string]any{"kind": singular, "images": images, "labels": orEmptyLabels(w.Spec.Template.Metadata.Labels)}
			if w.Spec.Replicas != nil {
				attrs["replicas"] = *w.Spec.Replicas
			}
			typ := TypeWorkload
			if looksLikeDatabase(images) {
				typ = TypeDatabase
			}
			ref := Ref{ExternalID: K8sExternalID(ns, singular, w.Metadata.Name)}
			res.add(Resource{Type: typ, Name: w.Metadata.Name, Namespace: ns, ExternalID: ref.ExternalID, Attributes: attrs})
			res.rel(ref, nsRef, RelRunsIn, false, "")
			workloads = append(workloads, wl{ref: ref, labels: w.Spec.Template.Metadata.Labels, envs: envs, name: w.Metadata.Name})
		}
	}
	var svcs list[k8sService]
	svcByName := map[string]Ref{}
	if err := getJSON(ctx, get, fmt.Sprintf("/api/v1/namespaces/%s/services", ns), "", &svcs); err != nil {
		res.errf("命名空间 %s 读取 services 失败：%v", ns, err)
	}
	exposedBy := map[string]string{} // workload external id -> service name (to skip self-dependency)
	for _, s := range svcs.Items {
		var ports []string
		for _, p := range s.Spec.Ports {
			ports = append(ports, fmt.Sprintf("%d/%s", p.Port, strings.ToLower(orStr(p.Protocol, "TCP"))))
		}
		ref := Ref{ExternalID: K8sExternalID(ns, "service", s.Metadata.Name)}
		res.add(Resource{Type: TypeService, Name: s.Metadata.Name, Namespace: ns, ExternalID: ref.ExternalID,
			Attributes: map[string]any{"serviceType": orStr(s.Spec.Type, "ClusterIP"), "ports": ports, "selector": orEmptyLabels(s.Spec.Selector)}})
		svcByName[s.Metadata.Name] = ref
		if len(s.Spec.Selector) == 0 {
			continue
		}
		for _, w := range workloads {
			if selectorMatches(s.Spec.Selector, w.labels) {
				res.rel(ref, w.ref, RelExposes, false, "selector "+selectorString(s.Spec.Selector))
				exposedBy[w.ref.ExternalID+"|"+s.Metadata.Name] = s.Metadata.Name
			}
		}
	}
	// depends_on inferred from environment variables naming other services in this namespace.
	for _, w := range workloads {
		seen := map[string]bool{}
		for _, e := range w.envs {
			for _, host := range hostTokens(e.Value, ns) {
				svc, ok := svcByName[host]
				if !ok || seen[host] || exposedBy[w.ref.ExternalID+"|"+host] != "" {
					continue
				}
				seen[host] = true
				res.rel(w.ref, svc, RelDependsOn, true, "环境变量 "+e.Name)
			}
		}
	}
	var ings list[k8sIngress]
	if err := getJSON(ctx, get, fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/ingresses", ns), "", &ings); err != nil {
		res.errf("命名空间 %s 读取 ingresses 失败：%v", ns, err)
	}
	for _, ing := range ings.Items {
		ref := Ref{ExternalID: K8sExternalID(ns, "ingress", ing.Metadata.Name)}
		var hosts []string
		backends := map[string]bool{}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			backends[ing.Spec.DefaultBackend.Service.Name] = true
		}
		for _, rule := range ing.Spec.Rules {
			if rule.Host != "" {
				hosts = append(hosts, rule.Host)
			}
			if rule.HTTP == nil {
				continue
			}
			for _, p := range rule.HTTP.Paths {
				if p.Backend.Service != nil {
					backends[p.Backend.Service.Name] = true
				}
			}
		}
		res.add(Resource{Type: TypeIngress, Name: ing.Metadata.Name, Namespace: ns, ExternalID: ref.ExternalID,
			Attributes: map[string]any{"hosts": hosts, "class": ing.Spec.IngressClassName}})
		names := make([]string, 0, len(backends))
		for b := range backends {
			names = append(names, b)
		}
		sort.Strings(names)
		for _, b := range names {
			if svc, ok := svcByName[b]; ok {
				res.rel(ref, svc, RelExposes, false, "后端服务 "+b)
			}
		}
	}
}

func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func orEmptyLabels(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func selectorMatches(sel, labels map[string]string) bool {
	if len(sel) == 0 {
		return false
	}
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func selectorString(sel map[string]string) string {
	parts := []string{}
	for _, k := range sortedKeys(sel) {
		parts = append(parts, k+"="+sel[k])
	}
	return strings.Join(parts, ",")
}

var hostSplit = regexp.MustCompile(`[^a-z0-9.\-]+`)

// hostTokens extracts candidate in-namespace service names from an env value such as
// "http://orders-db:5432/x", "redis.shop.svc.cluster.local" or a bare "payments".
func hostTokens(v, ns string) []string {
	var out []string
	for _, tok := range hostSplit.Split(strings.ToLower(v), -1) {
		tok = strings.Trim(tok, ".-")
		if tok == "" {
			continue
		}
		parts := strings.Split(tok, ".")
		switch {
		case len(parts) == 1:
			out = append(out, parts[0])
		case len(parts) >= 2 && parts[1] == ns:
			out = append(out, parts[0])
		case len(parts) >= 3 && parts[1] != ns && parts[2] == "svc":
			// another namespace's service: not resolvable within this namespace
		}
	}
	return out
}
