package gateway

import (
	"context"
	"errors"
	"testing"
)

func TestVerifiedChangesDemoteAfterTwoConsecutiveFailures(t *testing.T) {
	e := newP1(t, 4)
	fail := true
	e.g.tools["fake.change"].Verify = func(*Env, Args, *Plan, any) error {
		if fail {
			return errors.New("模拟验证失败")
		}
		return nil
	}
	level := func(want int) {
		t.Helper()
		var got int
		if err := e.pool.QueryRow(context.Background(), `SELECT trust_level FROM bots WHERE id=$1`, e.bot).Scan(&got); err != nil || got != want {
			t.Fatalf("want L%d got L%d: %v", want, got, err)
		}
	}
	invoke := func(want string, preview bool) {
		t.Helper()
		// A mutating step is consumed at most once per ExecutionGrant, so each change
		// attempt runs under its own task/grant.
		task := e.task(t, nil)
		if r := e.invoke(t, task, "fake.change", "order-api", "", preview); r.Status != want {
			t.Fatalf("want %s got %+v", want, r)
		}
	}
	invoke("error", false)
	level(4)
	fail = false
	invoke("ok", false)
	fail = true
	invoke("error", false)
	level(4)
	invoke("proposed", true)
	level(4)
	invoke("error", false)
	level(1)
	invoke("proposed", false)
	var n int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE target=$1 AND action='bot.trust' AND jsonb_array_length(detail->'toolCalls')=2`, "bot:"+e.bot).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit count %d: %v", n, err)
	}
}
