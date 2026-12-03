package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Plan is the dry-run result of a change: what will happen, the state it was computed
// against (precondition, used for CAS and the approval digest) and how to undo it.
type Plan struct {
	Summary      string         `json:"summary"`
	Impact       string         `json:"impact"`
	Rollback     string         `json:"rollback"`
	Precondition map[string]any `json:"precondition"`
}

// Tool is one atomic action exposed to Bots.
type Tool struct {
	Name         string
	Description  string
	Risk         string
	IntentAction string // optional built-in change directive implemented by this connector
	MinSandbox   int
	Schema       string
	Connection   func(a Args) string
	Target       func(a Args) policy.Target
	Plan         func(e *Env, a Args) (*Plan, error)
	Run          func(e *Env, a Args, p *Plan) (any, error)
	Verify       func(e *Env, a Args, p *Plan, res any) error
	Compensate   func(e *Env, a Args, p *Plan, res any) error
	Resource     func(a Args) string            // mutual-exclusion key for changes (B5); default derived from the target
	Escalate     func(a Args, p *Plan) []string // dry-run reasons that force high risk (B2)
}

// Args are validated tool arguments.
type Args map[string]any

func (a Args) S(k string) string {
	switch v := a[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (a Args) I(k string, def int) int {
	switch v := a[k].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (a Args) B(k string) bool {
	switch v := a[k].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// Env gives tools access to the broker (connections) and sandbox for one invocation.
type Env struct {
	Ctx      context.Context
	g        *Gateway
	task     *taskCtx
	tool     *Tool
	Sandbox  string
	readOnly bool
}

// k8s calls the Kubernetes API through the broker.
func (e *Env) call(conn, method, path, query string, body any, ctype string) (int, []byte, error) {
	if e.readOnly && method != "GET" {
		return 0, nil, fmt.Errorf("预演不允许 %s 请求", method)
	}
	lease, err := e.g.lease(e.Ctx, e.task, conn, !e.readOnly && e.tool.Risk != policy.RiskRead)
	if err != nil {
		return 0, nil, err
	}
	var raw json.RawMessage
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	err = e.g.broker.Do(e.Ctx, "POST", "/v1/proxy", map[string]any{"leaseId": lease, "method": method, "path": path,
		"query": query, "body": raw, "contentType": ctype}, &out)
	return out.Status, []byte(out.Body), err
}

func (e *Env) getJSON(conn, path, query string, v any) error {
	st, body, err := e.call(conn, "GET", path, query, nil, "")
	if err != nil {
		return err
	}
	if st != 200 {
		return upstreamErr(st, body)
	}
	return json.Unmarshal(body, v)
}

func upstreamErr(st int, body []byte) error {
	var k struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(body, &k)
	msg := k.Message + k.Error
	if msg == "" {
		msg = truncate(string(body), 300)
	}
	return fmt.Errorf("HTTP %d: %s", st, msg)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(已截断)"
}

const k8sTarget = `"cluster": {"type": "string", "pattern": "^[a-z0-9-]{1,63}$", "description": "集群（连接名）"},
	"namespace": {"type": "string", "pattern": "^[a-z0-9-]{1,63}$"}`

func k8sTgt(a Args) policy.Target {
	return policy.Target{Cluster: a.S("cluster"), Namespace: a.S("namespace")}
}
func clusterConn(a Args) string { return a.S("cluster") }

type objMeta struct {
	Name            string            `json:"name"`
	ResourceVersion string            `json:"resourceVersion"`
	Generation      int64             `json:"generation"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type pod struct {
	Metadata objMeta `json:"metadata"`
	Status   struct {
		Phase             string `json:"phase"`
		Reason            string `json:"reason"`
		ContainerStatuses []struct {
			Name         string `json:"name"`
			Ready        bool   `json:"ready"`
			RestartCount int    `json:"restartCount"`
			State        map[string]struct {
				Reason   string `json:"reason"`
				Message  string `json:"message"`
				ExitCode *int   `json:"exitCode"`
			} `json:"state"`
			LastState map[string]struct {
				Reason   string `json:"reason"`
				ExitCode *int   `json:"exitCode"`
			} `json:"lastState"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type deployment struct {
	Metadata objMeta `json:"metadata"`
	Spec     struct {
		Replicas *int `json:"replicas"`
		Template struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		Replicas           int   `json:"replicas"`
		ReadyReplicas      int   `json:"readyReplicas"`
		UpdatedReplicas    int   `json:"updatedReplicas"`
		AvailableReplicas  int   `json:"availableReplicas"`
	} `json:"status"`
}

func (d *deployment) replicas() int {
	if d.Spec.Replicas == nil {
		return 1
	}
	return *d.Spec.Replicas
}

func ownerDeployment(p pod) string {
	for _, o := range p.Metadata.OwnerReferences {
		if o.Kind == "ReplicaSet" {
			if i := strings.LastIndex(o.Name, "-"); i > 0 {
				return o.Name[:i]
			}
		}
		if o.Kind == "Deployment" {
			return o.Name
		}
	}
	return ""
}

func nsPath(a Args, rest string) string {
	return "/api/v1/namespaces/" + a.S("namespace") + rest
}

func appsPath(a Args, rest string) string {
	return "/apis/apps/v1/namespaces/" + a.S("namespace") + rest
}

func (e *Env) getDeployment(a Args, name string) (*deployment, error) {
	var d deployment
	if err := e.getJSON(clusterConn(a), appsPath(a, "/deployments/"+name), "", &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func deploymentView(d deployment) map[string]any {
	img := []string{}
	for _, c := range d.Spec.Template.Spec.Containers {
		img = append(img, c.Image)
	}
	return map[string]any{"name": d.Metadata.Name, "replicas": d.replicas(), "ready": d.Status.ReadyReplicas,
		"updated": d.Status.UpdatedReplicas, "available": d.Status.AvailableReplicas, "generation": d.Metadata.Generation,
		"observedGeneration": d.Status.ObservedGeneration, "images": img}
}

// waitRollout polls until the deployment converges or the deadline passes.
func (e *Env) waitRollout(a Args, name string, minGen int64, replicas int, d time.Duration) (*deployment, error) {
	deadline := time.Now().Add(d)
	var last *deployment
	for {
		dep, err := e.getDeployment(a, name)
		if err != nil {
			return nil, err
		}
		last = dep
		s := dep.Status
		if s.ObservedGeneration >= minGen && s.UpdatedReplicas >= replicas && s.AvailableReplicas >= replicas && s.ReadyReplicas >= replicas && s.Replicas == replicas {
			return dep, nil
		}
		if time.Now().After(deadline) {
			return last, fmt.Errorf("Deployment %s 未在 %s 内恢复: ready %d/%d, updated %d, available %d",
				name, d, s.ReadyReplicas, replicas, s.UpdatedReplicas, s.AvailableReplicas)
		}
		select {
		case <-e.Ctx.Done():
			return last, e.Ctx.Err()
		case <-time.After(e.g.pollEvery):
		}
	}
}

func mergePatch(e *Env, a Args, path string, patch map[string]any) (map[string]any, error) {
	st, body, err := e.call(clusterConn(a), "PATCH", path, "", patch, "application/merge-patch+json")
	if err != nil {
		return nil, err
	}
	if st == 409 {
		return nil, fmt.Errorf("版本冲突: 资源在审批后已被修改，计划失效 (%s)", upstreamErr(st, body))
	}
	if st != 200 {
		return nil, upstreamErr(st, body)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return out, nil
}

func builtinTools() []*Tool {
	return []*Tool{
		{
			Name: "k8s.read.pods", Risk: policy.RiskRead, Description: "列出命名空间内的 Pod 及状态、重启次数、异常原因",
			Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace"],"properties":{` + k8sTarget + `,
				"labelSelector":{"type":"string","maxLength":200}}}`,
			Connection: clusterConn, Target: k8sTgt,
			Run: func(e *Env, a Args, _ *Plan) (any, error) {
				var list struct{ Items []pod }
				q := ""
				if s := a.S("labelSelector"); s != "" {
					q = "labelSelector=" + url.QueryEscape(s)
				}
				if err := e.getJSON(clusterConn(a), nsPath(a, "/pods"), q, &list); err != nil {
					return nil, err
				}
				pods := []map[string]any{}
				unhealthy := []string{}
				for _, p := range list.Items {
					restarts, ready, reasons := 0, true, []string{}
					var prevExit *int
					for _, c := range p.Status.ContainerStatuses {
						restarts += c.RestartCount
						ready = ready && c.Ready
						for k, s := range c.State {
							if s.Reason != "" {
								reasons = append(reasons, s.Reason)
							} else if k != "running" {
								reasons = append(reasons, k)
							}
						}
						if t, ok := c.LastState["terminated"]; ok {
							reasons = append(reasons, "上次退出: "+t.Reason)
							prevExit = t.ExitCode
						}
					}
					if p.Status.Reason != "" {
						reasons = append(reasons, p.Status.Reason)
					}
					ok := ready && p.Status.Phase == "Running"
					if !ok {
						unhealthy = append(unhealthy, p.Metadata.Name)
					}
					item := map[string]any{"name": p.Metadata.Name, "phase": p.Status.Phase, "ready": ready, "restarts": restarts,
						"reasons": reasons, "deployment": ownerDeployment(p)}
					if prevExit != nil {
						item["lastExitCode"] = *prevExit
					}
					pods = append(pods, item)
				}
				return map[string]any{"pods": pods, "total": len(pods), "unhealthy": unhealthy}, nil
			},
		},
		{
			Name: "k8s.read.deployments", Risk: policy.RiskRead, Description: "查看 Deployment 副本、就绪情况、镜像与版本",
			Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace"],"properties":{` + k8sTarget + `,
				"name":{"type":"string","pattern":"^[a-z0-9.-]{1,253}$"}}}`,
			Connection: clusterConn, Target: k8sTgt,
			Run: func(e *Env, a Args, _ *Plan) (any, error) {
				if n := a.S("name"); n != "" {
					d, err := e.getDeployment(a, n)
					if err != nil {
						return nil, err
					}
					return deploymentView(*d), nil
				}
				var list struct{ Items []deployment }
				if err := e.getJSON(clusterConn(a), appsPath(a, "/deployments"), "", &list); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, d := range list.Items {
					out = append(out, deploymentView(d))
				}
				return map[string]any{"deployments": out}, nil
			},
		},
		{
			Name: "k8s.read.events", Risk: policy.RiskRead, Description: "读取命名空间事件（默认只看 Warning）",
			Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace"],"properties":{` + k8sTarget + `,
				"all":{"type":"boolean"}}}`,
			Connection: clusterConn, Target: k8sTgt,
			Run: func(e *Env, a Args, _ *Plan) (any, error) {
				var list struct {
					Items []struct {
						Type, Reason, Message string
						Count                 int
						LastTimestamp         string
						InvolvedObject        struct{ Kind, Name string }
					}
				}
				if err := e.getJSON(clusterConn(a), nsPath(a, "/events"), "", &list); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, ev := range list.Items {
					if !a.B("all") && ev.Type != "Warning" {
						continue
					}
					msg, _ := redact.String(truncate(ev.Message, 500))
					out = append(out, map[string]any{"type": ev.Type, "reason": ev.Reason, "object": ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Name,
						"message": msg, "count": ev.Count, "last": ev.LastTimestamp})
				}
				sort.SliceStable(out, func(i, j int) bool { return fmt.Sprint(out[i]["last"]) > fmt.Sprint(out[j]["last"]) })
				if len(out) > 50 {
					out = out[:50]
				}
				return map[string]any{"events": out, "untrusted": true}, nil
			},
		},
		{
			Name: "k8s.read.logs", Risk: policy.RiskRead, Description: "读取 Pod 日志（可读上一次容器的日志）",
			Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace","pod"],"properties":{` + k8sTarget + `,
				"pod":{"type":"string","pattern":"^[a-z0-9.-]{1,253}$"},"container":{"type":"string","pattern":"^[a-z0-9-]{1,63}$"},
				"previous":{"type":"boolean"},"tailLines":{"type":"integer","minimum":1,"maximum":2000}}}`,
			Connection: clusterConn, Target: k8sTgt,
			Run: func(e *Env, a Args, _ *Plan) (any, error) {
				q := url.Values{"tailLines": {strconv.Itoa(a.I("tailLines", 200))}}
				if a.B("previous") {
					q.Set("previous", "true")
				}
				if c := a.S("container"); c != "" {
					q.Set("container", c)
				}
				st, body, err := e.call(clusterConn(a), "GET", nsPath(a, "/pods/"+a.S("pod")+"/log"), q.Encode(), nil, "")
				if err != nil {
					return nil, err
				}
				if st != 200 {
					return nil, upstreamErr(st, body)
				}
				text, masked := redact.String(truncate(string(body), 20000))
				return map[string]any{"log": text, "redacted": masked, "untrusted": true}, nil
			},
		},
		{
			Name: "metrics.query", Risk: policy.RiskRead, Description: "PromQL 即时查询（连接名为 <cluster>-prometheus）",
			Schema: `{"type":"object","additionalProperties":false,"required":["cluster","query"],"properties":{
				"cluster":{"type":"string","pattern":"^[a-z0-9-]{1,63}$"},"query":{"type":"string","minLength":1,"maxLength":2000}}}`,
			Connection: func(a Args) string { return a.S("cluster") + "-prometheus" },
			Target:     func(a Args) policy.Target { return policy.Target{Cluster: a.S("cluster")} },
			Run: func(e *Env, a Args, _ *Plan) (any, error) {
				var out struct {
					Status string `json:"status"`
					Data   struct {
						Result []struct {
							Metric map[string]string `json:"metric"`
							Value  []any             `json:"value"`
						} `json:"result"`
					} `json:"data"`
				}
				if err := e.getJSON(a.S("cluster")+"-prometheus", "/api/v1/query", "query="+url.QueryEscape(a.S("query")), &out); err != nil {
					return nil, err
				}
				series := []map[string]any{}
				for i, r := range out.Data.Result {
					if i >= 50 {
						break
					}
					v := any(nil)
					if len(r.Value) == 2 {
						v = r.Value[1]
					}
					series = append(series, map[string]any{"metric": r.Metric, "value": v})
				}
				return map[string]any{"series": series}, nil
			},
		},
		restartTool(),
		scaleTool(),
		checkoutTool(),
		sandboxRunTool(),
		prCommentTool(), delegateTool(),
	}
}

func deploymentResource(a Args) string {
	return "k8s/" + a.S("cluster") + "/" + a.S("namespace") + "/deployment/" + a.S("deployment")
}

// scaleEscalations forces high risk for scale-to-zero and changes above 50% (B2).
func scaleEscalations(from, to int) []string {
	diff := to - from
	if diff < 0 {
		diff = -diff
	}
	switch {
	case to == 0:
		return []string{fmt.Sprintf("副本数缩到 0 会中断服务（%d → 0）", from)}
	case from > 0 && 2*diff > from:
		return []string{fmt.Sprintf("副本数变化超过 50%%（%d → %d）", from, to)}
	}
	return nil
}

const restartAnnotation = "warden.io/restartedAt"

func restartTool() *Tool {
	return &Tool{
		Resource: deploymentResource,
		Name:     "k8s.restart", Risk: policy.RiskChange, Description: "滚动重启 Deployment（按版本写入，失败自动回滚）",
		Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace","deployment"],"properties":{` + k8sTarget + `,
			"deployment":{"type":"string","pattern":"^[a-z0-9.-]{1,253}$"}}}`,
		Connection: clusterConn, Target: k8sTgt,
		Plan: func(e *Env, a Args) (*Plan, error) {
			d, err := e.getDeployment(a, a.S("deployment"))
			if err != nil {
				return nil, err
			}
			return &Plan{
				Summary:  fmt.Sprintf("滚动重启 %s/%s/%s（%d 个副本，当前就绪 %d）", a.S("cluster"), a.S("namespace"), a.S("deployment"), d.replicas(), d.Status.ReadyReplicas),
				Impact:   "逐个替换 Pod，期间可用副本数可能短暂下降",
				Rollback: "恢复 Pod 模板注解，触发回到原模板",
				Precondition: map[string]any{"resourceVersion": d.Metadata.ResourceVersion, "generation": d.Metadata.Generation,
					"replicas": d.replicas(), "previousRestartedAt": d.Spec.Template.Metadata.Annotations[restartAnnotation]},
			}, nil
		},
		Run: func(e *Env, a Args, p *Plan) (any, error) {
			out, err := mergePatch(e, a, appsPath(a, "/deployments/"+a.S("deployment")), map[string]any{
				"metadata": map[string]any{"resourceVersion": p.Precondition["resourceVersion"]},
				"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{
					restartAnnotation: time.Now().UTC().Format(time.RFC3339)}}}}})
			if err != nil {
				return nil, err
			}
			meta, _ := out["metadata"].(map[string]any)
			return map[string]any{"patched": true, "generation": meta["generation"]}, nil
		},
		Verify: func(e *Env, a Args, p *Plan, res any) error {
			gen := int64(toFloat(res.(map[string]any)["generation"]))
			_, err := e.waitRollout(a, a.S("deployment"), gen, toInt(p.Precondition["replicas"]), e.g.verifyTimeout)
			return err
		},
		Compensate: func(e *Env, a Args, p *Plan, _ any) error {
			var prev any
			if s, _ := p.Precondition["previousRestartedAt"].(string); s != "" {
				prev = s
			}
			_, err := mergePatch(e, a, appsPath(a, "/deployments/"+a.S("deployment")), map[string]any{
				"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{restartAnnotation: prev}}}}})
			return err
		},
	}
}

func scaleTool() *Tool {
	return &Tool{
		Resource: deploymentResource,
		Escalate: func(a Args, p *Plan) []string {
			return scaleEscalations(toInt(p.Precondition["replicas"]), a.I("replicas", 0))
		},
		Name: "k8s.scale", Risk: policy.RiskChange, Description: "调整 Deployment 副本数（按版本写入，失败恢复原副本数）",
		Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace","deployment","replicas"],"properties":{` + k8sTarget + `,
			"deployment":{"type":"string","pattern":"^[a-z0-9.-]{1,253}$"},"replicas":{"type":"integer","minimum":0,"maximum":50}}}`,
		Connection: clusterConn, Target: k8sTgt,
		Plan: func(e *Env, a Args) (*Plan, error) {
			d, err := e.getDeployment(a, a.S("deployment"))
			if err != nil {
				return nil, err
			}
			to := a.I("replicas", 0)
			if to == d.replicas() {
				return nil, fmt.Errorf("副本数已是 %d，无需变更", to)
			}
			return &Plan{
				Summary:      fmt.Sprintf("将 %s/%s/%s 副本数从 %d 调整为 %d", a.S("cluster"), a.S("namespace"), a.S("deployment"), d.replicas(), to),
				Impact:       map[bool]string{true: "缩容会终止部分 Pod", false: "扩容会占用更多资源"}[to < d.replicas()],
				Rollback:     fmt.Sprintf("恢复为 %d 个副本", d.replicas()),
				Precondition: map[string]any{"resourceVersion": d.Metadata.ResourceVersion, "generation": d.Metadata.Generation, "replicas": d.replicas()},
			}, nil
		},
		Run: func(e *Env, a Args, p *Plan) (any, error) {
			out, err := mergePatch(e, a, appsPath(a, "/deployments/"+a.S("deployment")), map[string]any{
				"metadata": map[string]any{"resourceVersion": p.Precondition["resourceVersion"]},
				"spec":     map[string]any{"replicas": a.I("replicas", 0)}})
			if err != nil {
				return nil, err
			}
			meta, _ := out["metadata"].(map[string]any)
			return map[string]any{"patched": true, "generation": meta["generation"]}, nil
		},
		Verify: func(e *Env, a Args, p *Plan, res any) error {
			_, err := e.waitRollout(a, a.S("deployment"), int64(toFloat(res.(map[string]any)["generation"])), a.I("replicas", 0), e.g.verifyTimeout)
			return err
		},
		Compensate: func(e *Env, a Args, p *Plan, _ any) error {
			_, err := mergePatch(e, a, appsPath(a, "/deployments/"+a.S("deployment")), map[string]any{"spec": map[string]any{"replicas": toInt(p.Precondition["replicas"])}})
			return err
		},
	}
}

const repoProp = `"repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},"connection":{"type":"string","pattern":"^[a-z0-9-]{1,63}$"}`

func gitConn(a Args) string {
	if c := a.S("connection"); c != "" {
		return c
	}
	return "github"
}

func checkoutTool() *Tool {
	return &Tool{
		Name: "git.checkout", Risk: policy.RiskRead, MinSandbox: 1, Description: "把仓库检出到沙箱 /workspace/repo（凭据不进入沙箱）",
		Schema: `{"type":"object","additionalProperties":false,"required":["repo"],"properties":{` + repoProp + `,
			"ref":{"type":"string","maxLength":200}}}`,
		Connection: gitConn, Target: func(a Args) policy.Target { return policy.Target{Repo: a.S("repo")} },
		Run: func(e *Env, a Args, _ *Plan) (any, error) {
			lease, err := e.g.lease(e.Ctx, e.task, gitConn(a), false)
			if err != nil {
				return nil, err
			}
			sbx, err := e.g.sandbox(e.Ctx, e.task)
			if err != nil {
				return nil, err
			}
			n, err := e.g.pipeArchive(e.Ctx, lease, a.S("repo"), a.S("ref"), sbx)
			if err != nil {
				return nil, err
			}
			return map[string]any{"repo": a.S("repo"), "ref": a.S("ref"), "path": "/workspace/repo", "bytes": n, "sandbox": sbx}, nil
		},
	}
}

func sandboxRunTool() *Tool {
	return &Tool{
		Name: "sandbox.run", Risk: policy.RiskRead, MinSandbox: 1, Description: "在任务的 S1 沙箱中运行命令（无网络、无凭据，工作目录 /workspace/repo）",
		Schema: `{"type":"object","additionalProperties":false,"required":["command"],"properties":{
			"command":{"type":"string","minLength":1,"maxLength":4000},"timeoutSec":{"type":"integer","minimum":1,"maximum":900}}}`,
		Target: func(Args) policy.Target { return policy.Target{} },
		Run: func(e *Env, a Args, _ *Plan) (any, error) {
			sbx, err := e.g.sandbox(e.Ctx, e.task)
			if err != nil {
				return nil, err
			}
			e.Sandbox = sbx
			cmd := "if [ -d /workspace/repo ]; then cd /workspace/repo; fi; " + a.S("command")
			res, err := e.g.execSandbox(e.Ctx, e.task, sbx, cmd, a.I("timeoutSec", 120))
			if err != nil {
				return nil, err
			}
			return map[string]any{"exitCode": res.ExitCode, "stdout": truncate(res.Stdout, 30000), "stderr": truncate(res.Stderr, 8000),
				"durationMs": res.DurationMs, "timedOut": res.TimedOut, "redacted": res.Redacted, "sandbox": sbx, "untrusted": true}, nil
		},
	}
}

func prCommentTool() *Tool {
	path := func(a Args, rest string) string { return "/repos/" + a.S("repo") + rest }
	return &Tool{
		Resource: func(a Args) string {
			return fmt.Sprintf("git/%s/%s/pr/%d", gitConn(a), strings.ToLower(a.S("repo")), a.I("number", 0))
		},
		Name: "git.pr.comment", Risk: policy.RiskChange, Description: "在 PR 下发表评审评论（失败可删除）",
		Schema: `{"type":"object","additionalProperties":false,"required":["repo","number","body"],"properties":{` + repoProp + `,
			"number":{"type":"integer","minimum":1},"body":{"type":"string","minLength":1,"maxLength":60000}}}`,
		Connection: gitConn, Target: func(a Args) policy.Target { return policy.Target{Repo: a.S("repo")} },
		Plan: func(e *Env, a Args) (*Plan, error) {
			var pr struct {
				State string `json:"state"`
				Head  struct {
					Sha string `json:"sha"`
				} `json:"head"`
			}
			if err := e.getJSON(gitConn(a), path(a, fmt.Sprintf("/pulls/%d", a.I("number", 0))), "", &pr); err != nil {
				return nil, err
			}
			if pr.State != "open" {
				return nil, fmt.Errorf("PR 状态为 %s，不能评论", pr.State)
			}
			return &Plan{Summary: fmt.Sprintf("在 %s#%d 发表评审评论（%d 字）", a.S("repo"), a.I("number", 0), len([]rune(a.S("body")))),
				Impact: "PR 参与者会收到通知", Rollback: "删除该评论", Precondition: map[string]any{"headSha": pr.Head.Sha}}, nil
		},
		Run: func(e *Env, a Args, p *Plan) (any, error) {
			st, body, err := e.call(gitConn(a), "POST", path(a, fmt.Sprintf("/issues/%d/comments", a.I("number", 0))), "", map[string]any{"body": a.S("body")}, "")
			if err != nil {
				return nil, err
			}
			if st != 201 {
				return nil, upstreamErr(st, body)
			}
			var c struct {
				ID      int64  `json:"id"`
				HTMLURL string `json:"html_url"`
			}
			_ = json.Unmarshal(body, &c)
			return map[string]any{"commentId": c.ID, "url": c.HTMLURL}, nil
		},
		Verify: func(e *Env, a Args, _ *Plan, res any) error {
			var c map[string]any
			return e.getJSON(gitConn(a), path(a, fmt.Sprintf("/issues/comments/%d", toInt(res.(map[string]any)["commentId"]))), "", &c)
		},
		Compensate: func(e *Env, a Args, _ *Plan, res any) error {
			m, _ := res.(map[string]any)
			if m == nil {
				return nil
			}
			st, body, err := e.call(gitConn(a), "DELETE", path(a, fmt.Sprintf("/issues/comments/%d", toInt(m["commentId"]))), "", nil, "")
			if err == nil && st != 204 {
				err = upstreamErr(st, body)
			}
			return err
		},
	}
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func toInt(v any) int { return int(toFloat(v)) }
