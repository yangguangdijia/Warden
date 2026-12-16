package plans

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestRedactMasksCredentialShapes(t *testing.T) {
	cases := map[string]string{
		"password=hunter2 user=bob":                  "password=*** user=bob",
		`{"api_key": "abc123xyz"}`:                   `{"api_key": "***"}`,
		"DB_PASSWORD: s3cr3t!":                       "DB_PASSWORD: ***",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9": "Authorization: Bearer ***",
		"aws AKIAIOSFODNN7EXAMPLE end":               "aws *** end",
		"aliyun LTAI5tAbCdEfGhIjKlMn end":            "aliyun *** end",
		"git https://bob:pa55@git.example.com/x":     "git https://***@git.example.com/x",
		"数据库密码：Abc@123，请勿外传":                         "数据库密码：***，请勿外传",
		"token ghp_0123456789abcdefghijABCDEFGHIJ":   "token ***",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"
	if got := Redact("key:\n" + key + "\nafter"); strings.Contains(got, "b3Blbn") || !strings.Contains(got, "after") {
		t.Fatalf("private key not masked: %q", got)
	}
	for _, keep := range []string{"重启 order-api 的 deployment", "error rate > 5% in namespace order", "see https://jira.example.com/browse/OPS-1"} {
		if Redact(keep) != keep {
			t.Errorf("benign text changed: %q -> %q", keep, Redact(keep))
		}
	}
}

func TestNormalizeMeta(t *testing.T) {
	now := time.Now()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	due := now.Add(48 * time.Hour)
	d := Details{Input: "x", Priority: "urgent", DueAt: &due,
		Links:       []string{" https://jira.example.com/OPS-1 ", "https://jira.example.com/OPS-1", "http://alert.example.com/a"},
		Attachments: []Attachment{{Name: "../../etc/app.log", Content: b64("line1\npassword=x")}, {Name: "dup.log", Content: b64("line1\npassword=x")}}}
	if err := d.normalizeMeta(now); err != nil {
		t.Fatal(err)
	}
	if len(d.Links) != 2 || len(d.Attachments) != 1 || d.Attachments[0].Name != "app.log" || d.Attachments[0].Mime != "text/plain" ||
		len(d.Attachments[0].SHA256) != 64 || d.Attachments[0].Content != "" || d.Attachments[0].data == nil {
		t.Fatalf("normalized: %+v", d)
	}
	png := "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 16)
	ok := Details{Attachments: []Attachment{{Name: "shot.png", Mime: "image/png", Content: b64(png)}}}
	if err := ok.normalizeMeta(now); err != nil || ok.Attachments[0].Mime != "image/png" || !ok.Attachments[0].IsImage() {
		t.Fatalf("png: %+v %v", ok.Attachments, err)
	}
	bad := map[string]Details{
		"priority":     {Priority: "p0"},
		"due":          {DueAt: ptr(now.AddDate(2, 0, 0))},
		"scheme":       {Links: []string{"ftp://x"}},
		"userinfo":     {Links: []string{"https://u:p@x.example.com"}},
		"script":       {Links: []string{"javascript:alert(1)"}},
		"too many":     {Links: []string{"http://a/1", "http://a/2", "http://a/3", "http://a/4", "http://a/5", "http://a/6"}},
		"binary":       {Attachments: []Attachment{{Name: "a.bin", Content: b64("\x00\x01\x02")}}},
		"svg":          {Attachments: []Attachment{{Name: "a.svg", Mime: "image/svg+xml", Content: b64("<svg/>")}}},
		"fake png":     {Attachments: []Attachment{{Name: "a.png", Mime: "image/png", Content: b64("hello")}}},
		"large":        {Attachments: []Attachment{{Name: "a.txt", Content: b64(strings.Repeat("a", MaxAttachmentBytes+1))}}},
		"bad base64":   {Attachments: []Attachment{{Name: "a.txt", Content: "!!!"}}},
		"no content":   {Attachments: []Attachment{{Name: "a.txt"}}},
		"six files":    {Attachments: make([]Attachment, 6)},
		"control name": {Attachments: []Attachment{{Name: "a\x01.txt", Content: b64("x")}}},
	}
	for name, details := range bad {
		if err := details.normalizeMeta(now); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestCharterToolsClassify(t *testing.T) {
	c := testdb.NewCharter("x", "o", "r", charter.Scope{}, []string{"k8s.read.*", "k8s.restart", "db.table.drop"})
	risks := map[string]string{}
	for _, tool := range CharterTools(c) {
		risks[tool.Name] = tool.Risk
	}
	if risks["k8s.read.pods"] != "read" || risks["k8s.restart"] != "change" || risks["db.table.drop"] != "high" || risks["k8s.scale"] != "" {
		t.Fatalf("risks: %v", risks)
	}
}
