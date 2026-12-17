package notify

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	body := []byte(`{"type":"review_pending"}`)
	sig := "sha256=" + Sign("s3cret", "1700000000", body)
	if !Verify("s3cret", "1700000000", body, sig) {
		t.Fatal("valid signature rejected")
	}
	for name, ok := range map[string]bool{
		"other secret":    Verify("other", "1700000000", body, sig),
		"other timestamp": Verify("s3cret", "1700000001", body, sig),
		"other body":      Verify("s3cret", "1700000000", []byte(`{"type":"x"}`), sig),
		"missing prefix":  Verify("s3cret", "1700000000", body, strings.TrimPrefix(sig, "sha256=")),
	} {
		if ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestWebhookDeliverySignsBody(t *testing.T) {
	t.Setenv(KeyEnv, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	sealed, err := seal([]byte("hook-secret"))
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		headers http.Header
		body    []byte
	}
	received := make(chan got, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- got{r.Header.Clone(), b}
	}))
	defer server.Close()
	j := &job{id: "d-1", kind: "webhook", typ: TypeReviewPending, username: "alice", config: map[string]string{"url": server.URL + "/hook"},
		secret: sealed, payload: Message{Title: "有新的待审需求方案", Body: "方案 p · 修订 1", Link: "#/console"},
		allowed: []string{"127.0.0.1"}, created: time.Now()}
	if err := (Dispatcher{HTTP: server.Client()}).send(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	r := <-received
	if r.headers.Get("X-Warden-Event") != TypeReviewPending || r.headers.Get("X-Warden-Delivery") != "d-1" {
		t.Fatalf("headers: %v", r.headers)
	}
	if !Verify("hook-secret", r.headers.Get("X-Warden-Timestamp"), r.body, r.headers.Get("X-Warden-Signature")) {
		t.Fatalf("signature does not verify: %v", r.headers)
	}
	if Verify("other", r.headers.Get("X-Warden-Timestamp"), r.body, r.headers.Get("X-Warden-Signature")) {
		t.Fatal("signature verifies with a different secret")
	}

	// 不在出站白名单的地址不发送，按永久失败处理。
	j.allowed = []string{"hooks.example.com"}
	err = (Dispatcher{HTTP: server.Client()}).send(context.Background(), j)
	var perm permanentError
	if !errors.As(err, &perm) || perm.msg != "host_not_allowed" {
		t.Fatalf("host outside allowlist: %v", err)
	}
	select {
	case <-received:
		t.Fatal("request sent to a host outside the allowlist")
	default:
	}
}
