package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yangguangdijia/warden/internal/httpx"
)

// lab is a tiny Kubernetes + Prometheus simulator for demos and E2E tests.
// Namespace "order": deployment order-api crash-loops because its DB dependency
// was down; a rollout restart brings it back. Namespace "payment" is healthy.
type labDeploy struct {
	ns, name, image string
	replicas        int
	generation, rv  int64
	annotations     map[string]string
	healthy         bool
	restarts        int
}

type lab struct {
	mu      sync.Mutex
	deploys map[string]*labDeploy
	token   string
	seq     int64
}

func newLab() *lab {
	l := &lab{deploys: map[string]*labDeploy{}, token: os.Getenv("WARDEN_LAB_TOKEN"), seq: 100}
	for _, d := range []*labDeploy{
		{ns: "order", name: "order-api", image: "registry.local/order-api:2.4.1", replicas: 2, generation: 3, healthy: false, restarts: 7},
		{ns: "order", name: "order-worker", image: "registry.local/order-worker:2.4.1", replicas: 1, generation: 2, healthy: true},
		{ns: "payment", name: "payment-api", image: "registry.local/payment-api:1.9.0", replicas: 2, generation: 5, healthy: true},
	} {
		d.annotations = map[string]string{}
		l.seq++
		d.rv = l.seq
		l.deploys[d.ns+"/"+d.name] = d
	}
	return l
}

func (d *labDeploy) json() map[string]any {
	ready := d.replicas
	if !d.healthy {
		ready = 0
	}
	return map[string]any{
		"metadata": map[string]any{"name": d.name, "namespace": d.ns, "resourceVersion": fmt.Sprint(d.rv), "generation": d.generation, "labels": map[string]string{"app": d.name}},
		"spec": map[string]any{"replicas": d.replicas, "template": map[string]any{
			"metadata": map[string]any{"annotations": d.annotations},
			"spec":     map[string]any{"containers": []map[string]any{{"name": d.name, "image": d.image}}}}},
		"status": map[string]any{"observedGeneration": d.generation, "replicas": d.replicas, "readyReplicas": ready, "updatedReplicas": d.replicas, "availableReplicas": ready},
	}
}

func (d *labDeploy) pods() []map[string]any {
	var out []map[string]any
	for i := 0; i < d.replicas; i++ {
		name := fmt.Sprintf("%s-7c9f%d-%c%c%c", d.name, d.generation, 'a'+i, 'k'+i, 'x'-i)
		cs := map[string]any{"name": d.name, "ready": d.healthy, "restartCount": 0, "state": map[string]any{"running": map[string]any{}}}
		phase := "Running"
		if !d.healthy {
			one := 1
			cs = map[string]any{"name": d.name, "ready": false, "restartCount": d.restarts + i,
				"state":     map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff", "message": "back-off 5m0s restarting failed container"}},
				"lastState": map[string]any{"terminated": map[string]any{"reason": "Error", "exitCode": one}}}
		}
		out = append(out, map[string]any{
			"metadata": map[string]any{"name": name, "namespace": d.ns, "resourceVersion": fmt.Sprint(d.rv), "labels": map[string]string{"app": d.name},
				"ownerReferences": []map[string]any{{"kind": "ReplicaSet", "name": fmt.Sprintf("%s-7c9f%d", d.name, d.generation)}}},
			"status": map[string]any{"phase": phase, "containerStatuses": []any{cs}},
		})
	}
	return out
}

func (l *lab) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if l.token != "" && !strings.HasPrefix(r.URL.Path, "/api/v1/query") && r.Header.Get("Authorization") != "Bearer "+l.token && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer lab-short-") {
		httpx.JSON(w, 401, map[string]any{"kind": "Status", "message": "Unauthorized"})
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/api/v1/query" || r.URL.Path == "/api/v1/query_range":
		l.prom(w, r)
	case len(p) == 7 && p[0] == "api" && p[4] == "serviceaccounts" && p[6] == "token" && r.Method == "POST":
		httpx.JSON(w, 201, map[string]any{"status": map[string]any{"token": fmt.Sprintf("lab-short-%d", time.Now().UnixNano()), "expirationTimestamp": time.Now().Add(15 * time.Minute)}})
	case len(p) == 5 && p[0] == "api" && p[4] == "pods":
		items := []map[string]any{}
		sel := strings.TrimPrefix(r.URL.Query().Get("labelSelector"), "app=")
		for _, d := range l.deploys {
			if d.ns == p[3] && (sel == "" || sel == d.name) {
				items = append(items, d.pods()...)
			}
		}
		httpx.JSON(w, 200, map[string]any{"kind": "PodList", "items": items})
	case len(p) == 7 && p[0] == "api" && p[4] == "pods" && p[6] == "log":
		for _, d := range l.deploys {
			if d.ns == p[3] && strings.HasPrefix(p[5], d.name+"-") {
				w.Header().Set("Content-Type", "text/plain")
				if !d.healthy {
					fmt.Fprint(w, "2026-12-01T02:41:07Z INFO starting order-api 2.4.1\n2026-12-01T02:41:07Z INFO connecting to postgres order-db.order.svc:5432\n"+
						"2026-12-01T02:41:12Z ERROR db ping failed: dial tcp 10.0.3.15:5432: connect: connection refused\n2026-12-01T02:41:12Z FATAL exiting: dependency order-db unavailable\n")
				} else {
					fmt.Fprintf(w, "2026-12-01T03:02:00Z INFO %s ready, serving on :8080\n", d.name)
				}
				return
			}
		}
		httpx.JSON(w, 404, map[string]any{"kind": "Status", "message": "pod not found"})
	case len(p) == 5 && p[0] == "api" && p[4] == "events":
		items := []map[string]any{}
		if d := l.deploys[p[3]+"/order-api"]; d != nil && !d.healthy {
			for _, pod := range d.pods() {
				name := pod["metadata"].(map[string]any)["name"]
				items = append(items, map[string]any{"type": "Warning", "reason": "BackOff", "count": d.restarts * 3, "lastTimestamp": time.Now().Add(-time.Minute),
					"message": "Back-off restarting failed container order-api in pod " + fmt.Sprint(name), "involvedObject": map[string]any{"kind": "Pod", "name": name}})
			}
			items = append(items, map[string]any{"type": "Normal", "reason": "Started", "count": 1, "lastTimestamp": time.Now().Add(-20 * time.Minute),
				"message": "Started container order-db (recovered after node maintenance)", "involvedObject": map[string]any{"kind": "Pod", "name": "order-db-0"}})
		}
		httpx.JSON(w, 200, map[string]any{"kind": "EventList", "items": items})
	case len(p) == 6 && p[0] == "apis" && p[5] == "deployments":
		items := []map[string]any{}
		for _, d := range l.deploys {
			if d.ns == p[4] {
				items = append(items, d.json())
			}
		}
		httpx.JSON(w, 200, map[string]any{"kind": "DeploymentList", "items": items})
	case len(p) == 7 && p[0] == "apis" && p[5] == "deployments":
		d := l.deploys[p[4]+"/"+p[6]]
		if d == nil {
			httpx.JSON(w, 404, map[string]any{"kind": "Status", "message": "deployment not found"})
			return
		}
		if r.Method == "PATCH" {
			l.patch(w, r, d)
			return
		}
		httpx.JSON(w, 200, d.json())
	default:
		httpx.JSON(w, 404, map[string]any{"kind": "Status", "message": "not found: " + r.URL.Path})
	}
}

func (l *lab) patch(w http.ResponseWriter, r *http.Request, d *labDeploy) {
	var body struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int `json:"replicas"`
			Template struct {
				Metadata struct {
					Annotations map[string]*string `json:"annotations"`
				} `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpx.JSON(w, 400, map[string]any{"kind": "Status", "message": err.Error()})
		return
	}
	if body.Metadata.ResourceVersion != "" && body.Metadata.ResourceVersion != fmt.Sprint(d.rv) {
		httpx.JSON(w, 409, map[string]any{"kind": "Status", "reason": "Conflict", "message": "the object has been modified; please apply your changes to the latest version"})
		return
	}
	if body.Spec.Replicas != nil {
		d.replicas = *body.Spec.Replicas
	}
	for k, v := range body.Spec.Template.Metadata.Annotations {
		if v == nil {
			delete(d.annotations, k)
		} else {
			d.annotations[k] = *v
			d.healthy, d.restarts = true, 0 // fresh pods: DB is back, so they start cleanly
		}
	}
	d.generation++
	l.seq++
	d.rv = l.seq
	httpx.JSON(w, 200, d.json())
}

func (l *lab) prom(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("query")
	result := []map[string]any{}
	now := float64(time.Now().Unix())
	for _, d := range l.deploys {
		if !strings.Contains(q, d.ns) && !strings.Contains(q, d.name) {
			continue
		}
		v := "0"
		switch {
		case strings.Contains(q, "restart"):
			if !d.healthy {
				v = fmt.Sprint(d.restarts)
			}
		case strings.Contains(q, "memory"):
			v = "183500800"
		case strings.Contains(q, "cpu"):
			v = "0.04"
		default:
			v = map[bool]string{true: "1", false: "0"}[d.healthy]
		}
		result = append(result, map[string]any{"metric": map[string]string{"namespace": d.ns, "deployment": d.name}, "value": []any{now, v}})
	}
	httpx.JSON(w, 200, map[string]any{"status": "success", "data": map[string]any{"resultType": "vector", "result": result}})
}

func runLab(ctx context.Context, addr string) error {
	l := newLab()
	slog.Info("warden lab (simulated k8s + prometheus) listening", "addr", addr)
	return httpx.Serve(ctx, addr, http.HandlerFunc(l.serveHTTP))
}
