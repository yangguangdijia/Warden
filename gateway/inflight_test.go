package gateway

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestInflightCancelOnlyReadOnlyCalls(t *testing.T) {
	g := &Gateway{}
	task := &taskCtx{ID: "task-1"}
	readCtx, doneRead := g.track(context.Background(), task, InvokeRequest{StepIdx: 0}, &Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, "call-read")
	writeCtx, doneWrite := g.track(context.Background(), task, InvokeRequest{StepIdx: 1}, &Tool{Name: "k8s.scale", Risk: policy.RiskChange}, "call-write")
	if list := g.inflight.list("task-1"); len(list) != 2 {
		t.Fatalf("inflight: %v", list)
	}
	if _, err := g.inflight.cancelCall("task-2", "call-read"); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("cancel across tasks: %v", err)
	}
	res, err := g.inflight.cancelCall("task-1", "call-read")
	if err != nil || !res.Cancelled || res.Mutating {
		t.Fatalf("cancel read: %+v %v", res, err)
	}
	if !errors.Is(context.Cause(readCtx), errCallCancelled) {
		t.Fatalf("read call context not cancelled: %v", context.Cause(readCtx))
	}
	res, err = g.inflight.cancelCall("task-1", "call-write")
	if err != nil || res.Cancelled || !res.Mutating {
		t.Fatalf("cancel write: %+v %v", res, err)
	}
	if writeCtx.Err() != nil {
		t.Fatal("a mutating call must never be cancelled")
	}
	doneRead()
	doneWrite()
	if _, err := g.inflight.cancelCall("task-1", "call-read"); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("finished call: %v", err)
	}
}

func isStatus(err error, status int) bool {
	var he *httpx.Error
	return errors.As(err, &he) && he.Status == status
}
