//go:build e2e

// Package e2e exercises Warden through its HTTP API. Run only on an isolated instance.
package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type object = map[string]any
type apiClient struct {
	base string
	http *http.Client
}

func (c apiClient) call(t *testing.T, method, path string, data any, hook string, code int, out any) {
	t.Helper()
	var b bytes.Buffer
	if data != nil {
		if err := json.NewEncoder(&b).Encode(data); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, c.base+path, &b)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if hook != "" {
		req.Header.Set("X-Warden-Token", hook)
	}
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != code {
		var problem struct {
			Error json.RawMessage `json:"error"`
		}
		_ = json.NewDecoder(res.Body).Decode(&problem)
		t.Fatalf("%s %s: HTTP %d (expected %d), %s", method, path, res.StatusCode, code, problem.Error)
	}
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}
func TestOperatorFlow(t *testing.T) {
	base := strings.TrimRight(os.Getenv("WARDEN_E2E_CORE"), "/")
	if base == "" {
		t.Skip("设置 WARDEN_E2E_CORE，指向专用测试实例")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		t.Fatal("只允许本机测试实例，请使用回环地址")
	}
	login := func(role string) apiClient {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := apiClient{base, &http.Client{Jar: jar, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
		user, pass := os.Getenv("WARDEN_E2E_"+role+"_USER"), os.Getenv("WARDEN_E2E_"+role+"_PASSWORD")
		if user == "" || pass == "" {
			t.Fatalf("缺少独立 %s 测试账号", role)
		}
		c.call(t, "POST", "/api/login", object{"username": user, "password": pass}, "", 200, nil)
		return c
	}
	applicant, admin := login("APPLICANT"), login("ADMIN")
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "e2e-" + hex.EncodeToString(suffix[:])
	var parsed struct {
		Form object `json:"form"`
	}
	applicant.call(t, "POST", "/api/applications/parse", object{"text": "我要一个 K8s 排障 Bot，只看 lab 集群的 order 命名空间，L1，只出方案"}, "", 200, &parsed)
	if parsed.Form["role"] != "k8s-troubleshooter" {
		t.Fatalf("解析角色不正确: %v", parsed.Form["role"])
	}
	parsed.Form["name"], parsed.Form["displayName"], parsed.Form["level"] = name, name, "L1"
	applicant.call(t, "POST", "/api/applications", parsed.Form, "", 201, nil)
	var approvals struct{ Approvals []struct{ ID, Title string } }
	admin.call(t, "GET", "/api/approvals?status=pending", nil, "", 200, &approvals)
	var aid string
	for _, a := range approvals.Approvals {
		if strings.Contains(a.Title, name) {
			aid = a.ID
			break
		}
	}
	if aid == "" {
		t.Fatal("未找到新申请的审批单")
	}
	var dec struct{ Status string }
	admin.call(t, "POST", "/api/approvals/"+aid+"/decide", object{"decision": "approve"}, "", 200, &dec)
	if dec.Status != "approved" {
		t.Fatalf("审批状态 %s", dec.Status)
	}
	for _, relay := range []bool{false, true} {
		var created struct {
			Mission struct {
				ID    string
				Tasks []struct {
					ID, Status string
					DependsOn  []string
				}
			}
		}
		applicant.call(t, "POST", "/api/missions", object{"input": "只读检查 order 命名空间 Pod 状态", "tasks": []object{{"bot": name}, {"bot": name}}, "relay": relay}, "", 201, &created)
		m := created.Mission
		if len(m.Tasks) != 2 || m.ID == "" {
			t.Fatal("任务网络未返回两个子任务")
		}
		if relay && (len(m.Tasks[1].DependsOn) != 1 || m.Tasks[1].DependsOn[0] != m.Tasks[0].ID || m.Tasks[1].Status != "blocked") {
			t.Fatal("接力任务没有等待上游")
		}
		if !relay && m.Tasks[1].Status != "queued" {
			t.Fatal("并行任务未入队")
		}
		var detail struct{ Tasks []object }
		applicant.call(t, "GET", "/api/missions/"+m.ID, nil, "", 200, &detail)
		if len(detail.Tasks) != 2 {
			t.Fatal("任务网络详情不完整")
		}
	}
	var rule struct {
		HookPath, Token string
		Watch           struct{ ID string }
	}
	applicant.call(t, "POST", "/api/watches", object{"name": name, "bot": name, "action": "task", "source": "webhook", "template": "只读检查 {{namespace}}", "maxLevel": 1, "maxPerHour": 2}, "", 201, &rule)
	if rule.Token == "" || rule.HookPath != "/hooks/"+rule.Watch.ID {
		t.Fatal("未返回正确接收地址或令牌")
	}
	type outcome struct {
		Status, TaskID, SignalID string
		Duplicate                bool
	}
	hook := func(id, fp string) outcome {
		t.Helper()
		var reply struct {
			Received int
			Outcomes []outcome
		}
		applicant.call(t, "POST", rule.HookPath, object{"id": id, "fingerprint": fp, "title": "测试通知", "severity": "critical", "labels": object{"namespace": "order"}}, rule.Token, 200, &reply)
		if reply.Received != 1 || len(reply.Outcomes) != 1 {
			t.Fatal("未返回唯一处理结果")
		}
		return reply.Outcomes[0]
	}
	one := hook("1", "f1")
	if one.TaskID == "" || one.Status != "dispatched" {
		t.Fatalf("未派工: %s", one.Status)
	}
	if replay := hook("1", "f1"); !replay.Duplicate || replay.TaskID != one.TaskID {
		t.Fatal("重投产生不同任务")
	}
	if d := hook("2", "f1"); d.Status != "deduplicated" {
		t.Fatalf("相同指纹应去重: %s", d.Status)
	}
	if hook("3", "f2").Status != "dispatched" || hook("4", "f3").Status != "rate_limited" {
		t.Fatal("每小时派工上限未生效")
	}
	var digest struct{ Hours int }
	applicant.call(t, "GET", "/api/digest?hours=24", nil, "", 200, &digest)
	if digest.Hours != 24 {
		t.Fatalf("晨报窗口 %d", digest.Hours)
	}
	applicant.call(t, "POST", "/api/tasks/"+one.TaskID+"/control", object{"action": "pause"}, "", 200, nil)
	var report struct {
		Interventions int
		ByBot         []object
		Query         object
	}
	applicant.call(t, "GET", "/api/metrics?bot="+name, nil, "", 200, &report)
	if len(report.ByBot) != 1 || report.Interventions < 1 || fmt.Sprint(report.ByBot[0]["bot"]) != name || fmt.Sprint(report.Query["bot"]) != name {
		t.Fatal("度量未返回指定 Bot")
	}
}
