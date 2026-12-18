package envdisc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// xingshuSource pulls the environment from 星枢 (Matrix SRE platform) over its read-only
// REST API (base /api/v1, Bearer API token, envelope {code,message,data}). Kubernetes
// objects carry the 星枢 cluster name so they merge with a direct K8s scan of the same
// cluster; every resource records its 星枢 id and console path.
type xingshuSource struct{}

var xsReadPath = regexp.MustCompile(`^/api/v1/(clusters|hosts|bastion/nodes|bastion/assets|oncall/schedules|oncall/current|observability/datasources)$` +
	`|^/api/v1/clusters/[0-9]+/(namespaces|network/services|workloads/(deployments|statefulsets|daemonsets))$` +
	`|^/api/v1/observability/prometheus/[0-9]+/(rules|query)$`)

func (xingshuSource) Kind() string  { return "xingshu" }
func (xingshuSource) Label() string { return "星枢" }
func (xingshuSource) ValidateScope(s Scope) error {
	for _, c := range s.Clusters {
		if c == "" || len(c) > 128 || strings.ContainsAny(c, "/?#") {
			return fmt.Errorf("集群名 %q 无效", c)
		}
	}
	return validNamespaces(s.Namespaces)
}
func (xingshuSource) ReadPath(p string) bool { return xsReadPath.MatchString(p) }

type xsEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func xsGet(ctx context.Context, f Fetcher, path string, q url.Values, v any) error {
	st, body, err := f.Get(ctx, path, q.Encode())
	if err != nil {
		return err
	}
	var env xsEnvelope
	_ = json.Unmarshal(body, &env)
	if st != 200 || env.Code != 0 {
		msg := env.Message
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", st)
		}
		if st == 401 || st == 403 {
			return fmt.Errorf("星枢拒绝读取 %s：%s（请确认 API Token 及其只读权限）", path, msg)
		}
		return fmt.Errorf("读取星枢 %s 失败：%s", path, msg)
	}
	return json.Unmarshal(env.Data, v)
}

// xsList pages through a list endpoint ({items,total} or a bare array).
func xsList[T any](ctx context.Context, f Fetcher, path string, q url.Values, sizeParam string) ([]T, error) {
	const maxPages = 50
	if q == nil {
		q = url.Values{}
	}
	var all []T
	var total int
	for page := 1; page <= maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		q.Set(sizeParam, "200")
		var raw json.RawMessage
		if err := xsGet(ctx, f, path, q, &raw); err != nil {
			return all, err
		}
		var arr []T
		if page == 1 && json.Unmarshal(raw, &arr) == nil && arr != nil {
			return arr, nil
		}
		var pg struct {
			Items []T  `json:"items"`
			Total *int `json:"total"`
			Page  *int `json:"page"`
		}
		if err := json.Unmarshal(raw, &pg); err != nil {
			return all, fmt.Errorf("星枢 %s 第 %d 页解析失败：%w", path, page, err)
		}
		if pg.Items == nil || pg.Total == nil || *pg.Total < 0 || (pg.Page != nil && *pg.Page != page) {
			return all, fmt.Errorf("星枢 %s 第 %d 页分页数据无效", path, page)
		}
		if page == 1 {
			total = *pg.Total
		}
		if *pg.Total != total || len(all)+len(pg.Items) > total {
			return all, fmt.Errorf("星枢 %s 第 %d 页返回的总数不一致", path, page)
		}
		all = append(all, pg.Items...)
		// The server can cap page size below 200. A short page alone never proves EOF.
		if len(all) == total {
			return all, nil
		}
		if len(pg.Items) == 0 {
			return all, fmt.Errorf("星枢 %s 第 %d 页提前返回空页（已读取 %d/%d 条）", path, page, len(all), total)
		}
	}
	return all, fmt.Errorf("星枢 %s 达到 %d 页上限（已读取 %d/%d 条）", path, maxPages, len(all), total)
}

// envFromName maps 星枢 env labels and common tree-node names to Warden environments.
func envFromName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "prod", "production", "prd", "生产", "生产环境", "线上":
		return "prod"
	case "staging", "stage", "pre", "uat", "预发", "预发布", "灰度":
		return "staging"
	case "test", "testing", "dev", "qa", "测试", "测试环境", "开发":
		return "test"
	}
	return ""
}

func (xingshuSource) Discover(ctx context.Context, f Fetcher, c Conn) Result {
	res := Result{Kind: "xingshu", Scope: map[string]any{"clusters": c.Scope.Clusters, "namespaces": c.Scope.Namespaces}}
	groups := map[string]string{} // business group name -> env hint, from the asset tree
	discoverXSClusters(ctx, f, c, &res)
	hostByIP := discoverXSHosts(ctx, f, &res)
	discoverXSBastion(ctx, f, &res, hostByIP, groups)
	discoverXSObservability(ctx, f, &res)
	discoverXSOncall(ctx, f, &res, groups)
	return res
}

func discoverXSClusters(ctx context.Context, f Fetcher, c Conn, res *Result) {
	type cluster struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Env       string `json:"env"`
		APIServer string `json:"api_server"`
		Version   string `json:"version"`
		Status    string `json:"status"`
	}
	clusters, err := xsList[cluster](ctx, f, "/api/v1/clusters", nil, "page_size")
	if err != nil {
		res.errf("%v", err)
	}
	nsAllowed := func(ns string) bool {
		return len(c.Scope.Namespaces) == 0 || slices.Contains(c.Scope.Namespaces, "*") || slices.Contains(c.Scope.Namespaces, ns)
	}
	for _, cl := range clusters {
		if len(c.Scope.Clusters) > 0 && !slices.Contains(c.Scope.Clusters, cl.Name) {
			continue
		}
		base := fmt.Sprintf("/api/v1/clusters/%d", cl.ID)
		link := "#/cluster/list/" + url.PathEscape(cl.Name)
		hints := map[string]string{}
		if e := envFromName(cl.Env); e != "" {
			hints["env"] = e
		}
		clRef := Ref{ExternalID: fmt.Sprintf("cluster/%d", cl.ID)}
		res.add(Resource{Type: TypeCluster, Name: cl.Name, Cluster: cl.Name, ExternalID: clRef.ExternalID, Link: link, Hints: hints,
			Attributes: map[string]any{"xingshuId": cl.ID, "env": cl.Env, "version": cl.Version, "status": cl.Status, "apiServer": cl.APIServer}})
		type ns struct {
			Name   string            `json:"name"`
			Status string            `json:"status"`
			Labels map[string]string `json:"labels"`
		}
		nss, err := xsList[ns](ctx, f, base+"/namespaces", nil, "page_size")
		if err != nil {
			res.errf("集群 %s：%v", cl.Name, err)
		}
		nsRefs := map[string]Ref{}
		for _, n := range nss {
			if !nsAllowed(n.Name) {
				continue
			}
			ref := Ref{ExternalID: fmt.Sprintf("cluster/%d/ns/%s", cl.ID, n.Name)}
			nsRefs[n.Name] = ref
			res.add(Resource{Type: TypeNamespace, Name: n.Name, Namespace: n.Name, Cluster: cl.Name, ExternalID: ref.ExternalID, Link: link, Hints: hints,
				Attributes: map[string]any{"status": n.Status, "labels": orEmptyLabels(n.Labels)}})
			res.rel(ref, clRef, RelRunsIn, false, "")
		}
		type workload struct {
			Kind      string            `json:"kind"`
			Namespace string            `json:"namespace"`
			Name      string            `json:"name"`
			Replicas  *int              `json:"replicas"`
			Images    []string          `json:"images"`
			Labels    map[string]string `json:"labels"`
		}
		var wls []wl
		for _, kind := range []string{"deployments", "statefulsets", "daemonsets"} {
			items, err := xsList[workload](ctx, f, base+"/workloads/"+kind, nil, "page_size")
			if err != nil {
				res.errf("集群 %s 读取 %s：%v", cl.Name, kind, err)
				continue
			}
			singular := strings.TrimSuffix(kind, "s")
			for _, w := range items {
				nsRef, ok := nsRefs[w.Namespace]
				if !ok {
					continue
				}
				typ := TypeWorkload
				if looksLikeDatabase(w.Images) {
					typ = TypeDatabase
				}
				attrs := map[string]any{"kind": singular, "images": orEmptyList(w.Images), "labels": orEmptyLabels(w.Labels)}
				if w.Replicas != nil {
					attrs["replicas"] = *w.Replicas
				}
				ref := Ref{ExternalID: fmt.Sprintf("cluster/%d/ns/%s/%s/%s", cl.ID, w.Namespace, singular, w.Name)}
				res.add(Resource{Type: typ, Name: w.Name, Namespace: w.Namespace, Cluster: cl.Name, ExternalID: ref.ExternalID,
					Link: "#/cluster/workloads/" + url.PathEscape(cl.Name), Hints: hints, Attributes: attrs})
				res.rel(ref, nsRef, RelRunsIn, false, "")
				// 星枢 returns the workload's own labels; they usually equal the pod labels.
				wls = append(wls, wl{ref: ref, labels: w.Labels, name: w.Name})
			}
		}
		type svc struct {
			Namespace string            `json:"namespace"`
			Name      string            `json:"name"`
			Type      string            `json:"type"`
			ClusterIP string            `json:"cluster_ip"`
			Selector  map[string]string `json:"selector"`
			Ports     []any             `json:"ports"`
		}
		svcs, err := xsList[svc](ctx, f, base+"/network/services", nil, "page_size")
		if err != nil {
			res.errf("集群 %s 读取服务：%v", cl.Name, err)
		}
		for _, s := range svcs {
			if _, ok := nsRefs[s.Namespace]; !ok {
				continue
			}
			ref := Ref{ExternalID: fmt.Sprintf("cluster/%d/ns/%s/service/%s", cl.ID, s.Namespace, s.Name)}
			res.add(Resource{Type: TypeService, Name: s.Name, Namespace: s.Namespace, Cluster: cl.Name, ExternalID: ref.ExternalID, Link: link, Hints: hints,
				Attributes: map[string]any{"serviceType": orStr(s.Type, "ClusterIP"), "selector": orEmptyLabels(s.Selector)}})
			for _, w := range wls {
				if strings.HasPrefix(w.ref.ExternalID, fmt.Sprintf("cluster/%d/ns/%s/", cl.ID, s.Namespace)) && selectorMatches(s.Selector, w.labels) {
					res.rel(ref, w.ref, RelExposes, true, "selector "+selectorString(s.Selector)+"（按工作负载标签推断）")
				}
			}
		}
	}
}

func orEmptyList(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func discoverXSHosts(ctx context.Context, f Fetcher, res *Result) map[string]int {
	type host struct {
		ID     int64             `json:"id"`
		Name   string            `json:"name"`
		IP     string            `json:"ip"`
		Env    string            `json:"env"`
		Labels map[string]string `json:"labels"`
		Online bool              `json:"online"`
		Facts  struct {
			Hostname        string `json:"hostname"`
			Platform        string `json:"platform"`
			PlatformVersion string `json:"platform_version"`
		} `json:"facts"`
	}
	hosts, err := xsList[host](ctx, f, "/api/v1/hosts", nil, "size")
	if err != nil {
		res.errf("%v", err)
	}
	byIP := map[string]int{}
	seenIDs := map[int64]bool{}
	for _, h := range hosts {
		// Without a page number, overlapping pages can still appear to reach total.
		if h.ID <= 0 || seenIDs[h.ID] {
			res.errf("星枢 /api/v1/hosts 返回无效或重复的主机 ID：%d", h.ID)
			continue
		}
		seenIDs[h.ID] = true
		hints := map[string]string{}
		if e := envFromName(h.Env); e != "" {
			hints["env"] = e
		}
		attrs := map[string]any{"xingshuId": h.ID, "ip": h.IP, "env": h.Env, "labels": orEmptyLabels(h.Labels),
			"hostname": h.Facts.Hostname, "os": strings.TrimSpace(h.Facts.Platform + " " + h.Facts.PlatformVersion)}
		if h.IP != "" {
			if _, dup := byIP[h.IP]; dup {
				continue
			}
			byIP[h.IP] = len(res.Resources)
		}
		res.add(Resource{Type: TypeHost, Name: h.Name, ExternalID: fmt.Sprintf("host/%d", h.ID),
			Link: "#/cluster/hosts?keyword=" + url.QueryEscape(h.Name), Hints: hints, Attributes: attrs})
	}
	return byIP
}

func discoverXSBastion(ctx context.Context, f Fetcher, res *Result, hostByIP map[string]int, groups map[string]string) {
	type node struct {
		ID       int64  `json:"id"`
		ParentID *int64 `json:"parent_id"`
		Name     string `json:"name"`
	}
	nodes, err := xsList[node](ctx, f, "/api/v1/bastion/nodes", nil, "size")
	if err != nil {
		res.errf("%v", err)
	}
	byID := map[int64]node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	pathOf := func(id int64) []string {
		var segs []string
		for i := 0; i < 16; i++ {
			n, ok := byID[id]
			if !ok {
				break
			}
			segs = append([]string{n.Name}, segs...)
			if n.ParentID == nil {
				break
			}
			id = *n.ParentID
		}
		return segs
	}
	type asset struct {
		ID       int64          `json:"id"`
		Name     string         `json:"name"`
		Host     string         `json:"host"`
		Port     int            `json:"port"`
		Protocol string         `json:"protocol"`
		Env      string         `json:"env"`
		NodeID   *int64         `json:"node_id"`
		Options  map[string]any `json:"options"`
	}
	assets, err := xsList[asset](ctx, f, "/api/v1/bastion/assets", nil, "size")
	if err != nil {
		res.errf("%v", err)
	}
	for _, a := range assets {
		hints := map[string]string{}
		env := envFromName(a.Env)
		var tree []string
		if a.NodeID != nil {
			tree = pathOf(*a.NodeID)
		}
		group := tree
		if len(tree) > 0 {
			if e := envFromName(tree[0]); e != "" {
				env, group = e, tree[1:]
			}
		}
		if g := strings.Join(group, "/"); g != "" {
			hints["group"] = g
			groups[g] = env
		} else if g, _ := a.Options["group"].(string); g != "" {
			hints["group"] = g
		}
		if env != "" {
			hints["env"] = env
		}
		link := "#/bastion/assets?q=" + url.QueryEscape(a.Name)
		attrs := map[string]any{"bastionAssetId": a.ID, "protocol": a.Protocol, "env": a.Env, "assetTree": strings.Join(tree, "/")}
		if a.Protocol == "ssh" {
			if i, ok := hostByIP[a.Host]; ok { // same machine as a 星枢 host: enrich, don't duplicate
				r := &res.Resources[i]
				for k, v := range attrs {
					r.Attributes[k] = v
				}
				r.Attributes["bastionLink"] = link
				for k, v := range hints {
					if r.Hints == nil {
						r.Hints = map[string]string{}
					}
					if _, set := r.Hints[k]; !set || k == "group" {
						r.Hints[k] = v
					}
				}
				continue
			}
			attrs["ip"] = a.Host
			attrs["port"] = a.Port
			hostByIP[a.Host] = len(res.Resources)
			res.add(Resource{Type: TypeHost, Name: a.Name, ExternalID: fmt.Sprintf("bastion/asset/%d", a.ID), Link: link, Hints: hints, Attributes: attrs})
			continue
		}
		attrs["address"] = fmt.Sprintf("%s:%d", a.Host, a.Port)
		if db, _ := a.Options["database"].(string); db != "" {
			attrs["database"] = db
		}
		res.add(Resource{Type: TypeDatabase, Name: a.Name, ExternalID: fmt.Sprintf("bastion/asset/%d", a.ID), Link: link, Hints: hints, Attributes: attrs})
	}
}

func discoverXSObservability(ctx context.Context, f Fetcher, res *Result) {
	type ds struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		Env  string `json:"env"`
	}
	var list []ds
	if err := xsGet(ctx, f, "/api/v1/observability/datasources", url.Values{"type": {"prometheus"}}, &list); err != nil {
		res.errf("%v", err)
		return
	}
	for _, d := range list {
		prefix := fmt.Sprintf("/api/v1/observability/prometheus/%d", d.ID)
		get := func(ctx context.Context, path, query string) (int, []byte, error) {
			// Re-shape 星枢's envelope into the Prometheus API shape for DiscoverPrometheus.
			var p, q string
			switch path {
			case "/api/v1/rules":
				p, q = prefix+"/rules", "type=alert"
			case "/api/v1/targets":
				p, q = prefix+"/query", "query=up"
			default:
				return 404, nil, nil
			}
			var raw json.RawMessage
			if err := xsGet(ctx, f, p, mustQuery(q), &raw); err != nil {
				return 0, nil, err
			}
			if path == "/api/v1/rules" {
				var probe struct {
					Groups json.RawMessage `json:"groups"`
					Data   json.RawMessage `json:"data"`
				}
				_ = json.Unmarshal(raw, &probe)
				if probe.Groups != nil {
					raw, _ = json.Marshal(map[string]any{"data": map[string]any{"groups": probe.Groups}})
				}
				return 200, raw, nil
			}
			var vec struct {
				Result []struct {
					Metric map[string]string `json:"metric"`
					Value  []any             `json:"value"`
				} `json:"result"`
				Data *struct {
					Result []struct {
						Metric map[string]string `json:"metric"`
						Value  []any             `json:"value"`
					} `json:"result"`
				} `json:"data"`
			}
			_ = json.Unmarshal(raw, &vec)
			if vec.Data != nil {
				vec.Result = vec.Data.Result
			}
			var targets []map[string]any
			for _, r := range vec.Result {
				health := "unknown"
				if len(r.Value) == 2 {
					if v, _ := r.Value[1].(string); v == "1" {
						health = "up"
					} else {
						health = "down"
					}
				}
				targets = append(targets, map[string]any{"labels": r.Metric, "health": health})
			}
			out, _ := json.Marshal(map[string]any{"data": map[string]any{"activeTargets": targets}})
			return 200, out, nil
		}
		part := DiscoverPrometheus(ctx, get)
		for i := range part.Resources {
			r := &part.Resources[i]
			old := r.ExternalID
			r.ExternalID = fmt.Sprintf("prom/%d/%s", d.ID, old)
			r.Attributes["datasource"] = d.Name
			r.Link = "#/observability/alerts?datasource=" + url.QueryEscape(d.Name)
			if e := envFromName(d.Env); e != "" {
				r.Hints = map[string]string{"env": e}
			}
		}
		fix := func(ref *Ref) {
			if ref.ExternalID != "" {
				ref.ExternalID = fmt.Sprintf("prom/%d/%s", d.ID, ref.ExternalID)
			}
		}
		for i := range part.Relations {
			fix(&part.Relations[i].From)
			fix(&part.Relations[i].To)
		}
		for _, e := range part.Errors {
			res.errf("数据源 %s：%s", d.Name, e)
		}
		res.Resources = append(res.Resources, part.Resources...)
		res.Relations = append(res.Relations, part.Relations...)
	}
}

func mustQuery(q string) url.Values {
	v, _ := url.ParseQuery(q)
	return v
}

func discoverXSOncall(ctx context.Context, f Fetcher, res *Result, groups map[string]string) {
	type cur struct {
		Schedule string `json:"schedule"`
		Env      string `json:"env"`
		Username string `json:"username"`
	}
	var current struct {
		Items []cur `json:"items"`
	}
	if err := xsGet(ctx, f, "/api/v1/oncall/current", nil, &current); err != nil {
		res.errf("%v", err) // optional module: the map is still useful without it
		return
	}
	bySchedule := map[string]cur{}
	for _, c := range current.Items {
		if _, ok := bySchedule[c.Schedule]; !ok {
			bySchedule[c.Schedule] = c
		}
	}
	// Attach on-call ownership to resources whose business group matches a schedule name.
	for i := range res.Resources {
		r := &res.Resources[i]
		if g := r.Hints["group"]; g != "" {
			if c, ok := bySchedule[g]; ok {
				r.Attributes["oncallSchedule"] = c.Schedule
				r.Attributes["oncall"] = c.Username
			}
		}
	}
	if res.Scope == nil {
		res.Scope = map[string]any{}
	}
	sched := []map[string]string{}
	for _, c := range current.Items {
		sched = append(sched, map[string]string{"schedule": c.Schedule, "env": c.Env, "username": c.Username})
	}
	res.Scope["oncall"] = sched
	_ = groups
}
