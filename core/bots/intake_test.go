package bots

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func intakeRoles(t *testing.T) []roles.Role {
	t.Helper()
	list, err := roles.LoadDir("../../roles")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func intakeUser() *User {
	return &User{Username: "alice", Team: "sre", Scopes: charter.Scope{
		Clusters: []string{"lab"}, Namespaces: []string{"order"}, Repos: []string{"org/app"},
	}}
}

func TestParseRequestFields(t *testing.T) {
	text := "帮我申请 K8s 排障 Bot，prod 集群，order 命名空间，namespace payment，不能扩容和重启，工作日 10:00-18:00，委派给 ops-helper，协作 Bot ops-helper，L3"
	f, notes, err := ParseRequest(text, intakeRoles(t), intakeUser())
	if err != nil {
		t.Fatal(err)
	}
	if f.Role != "k8s-troubleshooter" || f.Name != "k8s-order" || f.Level != "L3" ||
		f.Team != "sre" || f.Description != text || f.Justification != text {
		t.Fatalf("解析字段错误: %+v", f)
	}
	if !slices.Equal(f.Clusters, []string{"prod"}) || !slices.Equal(f.Namespaces, []string{"order", "payment"}) ||
		!slices.Equal(f.DisableTools, []string{"k8s.scale", "k8s.restart"}) ||
		!slices.Equal(f.DelegateTo, []string{"ops-helper"}) || f.ProdChangeWindow != "Mon-Fri 10:00-18:00" {
		t.Fatalf("抽取结果错误: %+v", f)
	}
	if f.Repos == nil || notes == nil || f.MonthlyTokensCNY != 300 || f.SandboxHours != 50 || f.ExpiresDays != 180 {
		t.Fatalf("默认值/数组错误: %+v notes=%v", f, notes)
	}
}

func TestParseRequestLevelsAndNegation(t *testing.T) {
	cases := []struct {
		text, level string
		disabled    []string
	}{
		{"K8s 排障，order 命名空间", "L1", []string{}},
		{"K8s 排障，只读", "L0", []string{}},
		{"K8s 排障，只看 order 命名空间，不能扩缩容", "L0", []string{"k8s.scale"}},
		{"K8s 排障，观察", "L0", []string{}},
		{"K8s 排障，只出方案", "L1", []string{}},
		{"K8s 排障，建议", "L1", []string{}},
		{"K8s 排障，审批后执行", "L2", []string{}},
		{"K8s 排障，不要审批后执行", "L1", []string{}},
		{"K8s 排障，不允许观察和重启", "L1", []string{"k8s.restart"}},
		{"K8s 排障，禁止 L3", "L1", []string{}},
		{"K8s 排障，别审批后执行，L0", "L0", []string{}},
		{"K8s 排障，L3，只读", "L0", []string{}},
		{"K8s 排障，L3 L1", "L1", []string{}},
		{"K8s 排障，不能在 prod 集群 kube-system 命名空间重启，order 命名空间", "L1", []string{"k8s.restart"}},
		{"代码评审 org/app，不要评论或回帖", "L1", []string{"git.pr.comment"}},
		{"K8s 排障，不要评论", "L1", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.text, func(t *testing.T) {
			f, _, err := ParseRequest(tc.text, intakeRoles(t), intakeUser())
			if err != nil {
				t.Fatal(err)
			}
			if f.Level != tc.level || !slices.Equal(f.DisableTools, tc.disabled) {
				t.Fatalf("禁止词产生了错误授权: %+v", f)
			}
			if slices.Contains(f.Clusters, "prod") || slices.Contains(f.Namespaces, "kube-system") {
				t.Fatalf("禁止子句里的资源被授权: %+v", f)
			}
		})
	}
	for level := 0; level <= 3; level++ {
		want := fmt.Sprintf("L%d", level)
		f, _, err := ParseRequest("K8s 排障，"+want, intakeRoles(t), intakeUser())
		if err != nil || f.Level != want {
			t.Fatalf("显式 %s: %+v %v", want, f, err)
		}
	}
}

func TestParseRequestScopeAndName(t *testing.T) {
	u := intakeUser()
	u.Scopes.Clusters = []string{"lab", "prod"}
	f, _, err := ParseRequest("代码评审 org/app org/lib，禁止协作 Bot hidden-bot", intakeRoles(t), u)
	if err != nil {
		t.Fatal(err)
	}
	if f.Name != "code-app" || !slices.Equal(f.Repos, []string{"org/app", "org/lib"}) || len(f.Clusters) != 0 || len(f.DelegateTo) != 0 {
		t.Fatalf("资源/命名错误: %+v", f)
	}
	u.Scopes.Clusters = []string{"*"}
	f, _, err = ParseRequest("K8s 排障，namespace order", intakeRoles(t), u)
	if err != nil || len(f.Clusters) != 0 {
		t.Fatalf("通配权限不得成为默认集群: %+v %v", f, err)
	}
	f, _, err = ParseRequest("K8s 排障，namespace "+strings.Repeat("a", 60), intakeRoles(t), intakeUser())
	if err != nil || f.Name != "k8s-bot" {
		t.Fatalf("名称兜底错误: %+v %v", f, err)
	}
	f, _, err = ParseRequest("代码评审 https://host/org/app org/repo/branch", intakeRoles(t), intakeUser())
	if err != nil || len(f.Repos) != 0 {
		t.Fatalf("URL/三级路径不应当作仓库: %+v %v", f, err)
	}
}

func TestParseRequestRoleScoreAndTie(t *testing.T) {
	a := roles.Role{Name: "alpha-helper", Title: "甲角色", Keywords: []string{"诊断", "诊断"}}
	z := roles.Role{Name: "zeta-helper", Title: "乙角色", Keywords: []string{"诊断"}}
	for _, list := range [][]roles.Role{{z, a}, {a, z}} {
		f, notes, err := ParseRequest("诊断", list, intakeUser())
		if err != nil || f.Role != a.Name || !strings.Contains(strings.Join(notes, "；"), "同分") {
			t.Fatalf("角色并列不确定: %+v %v %v", f, notes, err)
		}
		f, _, err = ParseRequest("诊断，乙角色", list, intakeUser())
		if err != nil || f.Role != z.Name {
			t.Fatalf("标题权重错误: %+v %v", f, err)
		}
	}
}

func TestParseRequestErrorsAndLength(t *testing.T) {
	for _, tc := range []struct{ text, field string }{
		{"  \n", "text"}, {"K8s" + strings.Repeat("字", 3998), "text"},
		{"K8s" + string([]byte{0xff}), "text"}, {"请帮我做些事情", "role"},
		{"K8s 排障，L4", "level"}, {"K8s 排障，工作日 25:00-18:00", "prodChangeWindow"},
		{"K8s 排障，Mon-Fri 18:00-10:00", "prodChangeWindow"},
		{"K8s 排障，工作日 10:00-18:00，Mon-Fri 11:00-18:00", "prodChangeWindow"},
	} {
		_, _, err := ParseRequest(tc.text, intakeRoles(t), intakeUser())
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != 400 || he.Code != "invalid_form" || he.Field != tc.field {
			t.Fatalf("%q: 需要稳定字段错误，实际 %v", tc.text, err)
		}
		if tc.field == "role" && he.Message != "无法判断角色，请在表单中选择" {
			t.Fatal(he.Message)
		}
	}
	if _, _, err := ParseRequest("K8s"+strings.Repeat("字", 3997), intakeRoles(t), intakeUser()); err != nil {
		t.Fatalf("恰好 4000 字符应通过: %v", err)
	}
}

func TestParseRequestUsesGenerateNarrowing(t *testing.T) {
	list, u := intakeRoles(t), intakeUser()
	f, _, err := ParseRequest("K8s 排障，cluster lab，cluster prod，order 命名空间，namespace kube-system，L3，不能扩缩容", list, u)
	if err != nil {
		t.Fatal(err)
	}
	var role *roles.Role
	for i := range list {
		if list[i].Name == f.Role {
			role = &list[i]
		}
	}
	if role == nil {
		t.Fatal("缺少角色")
	}
	c, d, err := Generate(role, f, u, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Spec.Scope.Clusters, []string{"lab"}) || !slices.Equal(c.Spec.Scope.Namespaces, []string{"order"}) ||
		slices.Contains(c.Spec.Tools.Allow, "k8s.scale") || d.TrustLevel != 2 || len(d.Warnings) < 3 {
		t.Fatalf("未复用生成器收窄和首次 L2 上限: %+v %+v", c.Spec, d)
	}
	f, _, err = ParseRequest("K8s 排障，prod 集群，order 命名空间", list, u)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Generate(role, f, u, time.Now()); err == nil {
		t.Fatal("范围收窄为空必须报错")
	}
}
