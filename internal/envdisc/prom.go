package envdisc

import (
	"context"
	"regexp"
	"sort"
)

// DiscoverPrometheus reads scrape targets and alerting rules (read-only API) and links them
// to services/workloads by their namespace/service/job labels.
func DiscoverPrometheus(ctx context.Context, get Getter) Result {
	res := Result{Kind: "prometheus", Scope: map[string]any{}}
	var targets struct {
		Data struct {
			ActiveTargets []struct {
				Labels    map[string]string `json:"labels"`
				ScrapeURL string            `json:"scrapeUrl"`
				Health    string            `json:"health"`
			} `json:"activeTargets"`
		} `json:"data"`
	}
	jobTargets := map[string][]string{}
	if err := getJSON(ctx, get, "/api/v1/targets", "state=active", &targets); err != nil {
		res.errf("读取抓取目标失败：%v", err)
	}
	seen := map[string]bool{}
	for _, t := range targets.Data.ActiveTargets {
		job, inst := t.Labels["job"], t.Labels["instance"]
		if job == "" {
			continue
		}
		id := "target/" + job + "/" + inst
		if seen[id] {
			continue
		}
		seen[id] = true
		ns := t.Labels["namespace"]
		res.add(Resource{Type: TypeAlertTarget, Name: job + " " + inst, Namespace: ns, ExternalID: id,
			Attributes: map[string]any{"job": job, "instance": inst, "health": t.Health, "scrapeUrl": t.ScrapeURL}})
		jobTargets[job] = append(jobTargets[job], id)
		if svc := t.Labels["service"]; svc != "" {
			res.rel(Ref{ExternalID: id}, Ref{Type: TypeService, Namespace: ns, Name: svc}, RelMonitors, false, "抓取标签 service="+svc)
		} else if pod := t.Labels["pod"]; pod == "" && ns != "" {
			res.rel(Ref{ExternalID: id}, Ref{Type: TypeService, Namespace: ns, Name: job}, RelMonitors, true, "按 job 名推断")
		}
	}
	var rules struct {
		Data struct {
			Groups []struct {
				Name  string `json:"name"`
				Rules []struct {
					Type   string            `json:"type"`
					Name   string            `json:"name"`
					Query  string            `json:"query"`
					Labels map[string]string `json:"labels"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"data"`
	}
	if err := getJSON(ctx, get, "/api/v1/rules", "type=alert", &rules); err != nil {
		res.errf("读取告警规则失败：%v", err)
	}
	for _, g := range rules.Data.Groups {
		for _, r := range g.Rules {
			if r.Type != "alerting" || r.Name == "" {
				continue
			}
			id := "rule/" + g.Name + "/" + r.Name
			if seen[id] {
				continue
			}
			seen[id] = true
			res.add(Resource{Type: TypeAlertRule, Name: r.Name, ExternalID: id,
				Attributes: map[string]any{"group": g.Name, "expr": r.Query, "severity": r.Labels["severity"]}})
			sel := matchers(r.Query)
			for _, job := range sel["job"] {
				ids := append([]string(nil), jobTargets[job]...)
				sort.Strings(ids)
				for _, tid := range ids {
					res.rel(Ref{ExternalID: id}, Ref{ExternalID: tid}, RelMonitors, false, "表达式 job="+job)
				}
			}
			ns := first(sel["namespace"])
			for _, svc := range sel["service"] {
				res.rel(Ref{ExternalID: id}, Ref{Type: TypeService, Namespace: ns, Name: svc}, RelMonitors, ns == "", "表达式 service="+svc)
			}
			for _, d := range append(sel["deployment"], sel["statefulset"]...) {
				res.rel(Ref{ExternalID: id}, Ref{Type: TypeWorkload, Namespace: ns, Name: d}, RelMonitors, ns == "", "表达式 "+d)
			}
		}
	}
	return res
}

var matcherRe = regexp.MustCompile(`\b(job|namespace|service|deployment|statefulset)\s*=\s*"([A-Za-z0-9_.:\-]+)"`)

func matchers(expr string) map[string][]string {
	out := map[string][]string{}
	for _, m := range matcherRe.FindAllStringSubmatch(expr, -1) {
		dup := false
		for _, v := range out[m[1]] {
			dup = dup || v == m[2]
		}
		if !dup {
			out[m[1]] = append(out[m[1]], m[2])
		}
	}
	return out
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}
