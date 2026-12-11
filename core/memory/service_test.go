package memory

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestScopeValidation(t *testing.T) {
	for _, x := range []struct {
		s  Scope
		ok bool
	}{{Scope{"global", "global"}, true}, {Scope{"global", "x"}, false}, {Scope{"bot", "x"}, true}, {Scope{"user", " "}, false}, {Scope{"other", "x"}, false}} {
		if x.s.valid() != x.ok {
			t.Fatal(x)
		}
	}
}
func TestInvalidInputs(t *testing.T) {
	s := Service{}
	if _, err := s.SubmitCandidate(context.Background(), "", Candidate{}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := s.Recall(context.Background(), Scope{}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
func TestGovernancePG(t *testing.T) {
	p := testdb.Open(t)
	ctx := context.Background()
	s := Service{Pool: p}
	a := testdb.User(t, p, "memory-owner", "", nil, charter.Scope{})
	b := testdb.User(t, p, "memory-reviewer", "", nil, charter.Scope{})
	sc := Scope{"project", "one"}
	submit := func(key, content string) Candidate {
		t.Helper()
		c, err := s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: key, Content: content})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	recall := func(scope Scope, n int) {
		t.Helper()
		m, err := s.Recall(ctx, scope)
		if err != nil || len(m) != n {
			t.Fatalf("recall: %+v %v", m, err)
		}
	}
	c := submit("k", "private secret")
	recall(sc, 0)
	m, err := s.ApproveCandidate(ctx, b, c.ID, Approval{})
	if err != nil {
		t.Fatal(err)
	}
	recall(sc, 1)
	recall(Scope{"project", "other"}, 0)
	next := submit("k", "replacement")
	_, err = s.ApproveCandidate(ctx, b, next.ID, Approval{})
	var conflict *ConflictError
	if !errors.As(err, &conflict) || conflict.MemoryID != m.ID {
		t.Fatalf("conflict %v", err)
	}
	newM, err := s.ApproveCandidate(ctx, b, next.ID, Approval{ReplaceExisting: true})
	if err != nil || newM.SupersedesID == nil || *newM.SupersedesID != m.ID {
		t.Fatalf("replace %+v %v", newM, err)
	}
	rejected := submit("r", "reject content")
	if err = s.RejectCandidate(ctx, b, rejected.ID, "not useful"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApproveCandidate(ctx, b, rejected.ID, Approval{}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	exp := submit("expiry", "expiry content")
	deadline := time.Now().Add(time.Second)
	if _, err = s.ApproveCandidate(ctx, b, exp.ID, Approval{ExpiresAt: &deadline}); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `UPDATE memories SET expires_at=now()-interval '1 second' WHERE candidate_id=$1`, exp.ID); err != nil {
		t.Fatal(err)
	}
	recall(sc, 1)
	n, err := s.SweepExpired(ctx, b)
	if err != nil || n != 1 {
		t.Fatalf("sweep %d %v", n, err)
	}
	duplicate := submit("else", "replacement")
	if err = s.Forget(ctx, b, newM.ID, "remove"); err != nil {
		t.Fatal(err)
	}
	recall(sc, 0)
	if _, err = s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "again", Content: "replacement"}); !errors.Is(err, ErrForgotten) {
		t.Fatal(err)
	}
	if _, err = s.ApproveCandidate(ctx, b, duplicate.ID, Approval{}); !errors.Is(err, ErrForgotten) {
		t.Fatal(err)
	}
	ts, err := s.ExportTombstones(ctx)
	if err != nil || len(ts) != 1 {
		t.Fatal(ts, err)
	}
	for i := 0; i < 2; i++ {
		if err = s.ApplyTombstones(ctx, b, ts); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err = p.QueryRow(ctx, `SELECT count(*) FROM memory_candidates WHERE content='replacement'`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	var leaks int
	if err = p.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'memory.%' AND (detail::text LIKE '%replacement%' OR target LIKE '%replacement%' OR detail::text LIKE '%private secret%')`).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatal(leaks, err)
	}
	v, err := audit.Verify(ctx, p)
	if err != nil || !v.OK {
		t.Fatal(v, err)
	}
	var denied int
	if err = p.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('memory.submit_forgotten','memory.approve_forgotten')`).Scan(&denied); err != nil || denied != 2 {
		t.Fatal(denied, err)
	}
}
func TestConcurrentForgetAndSubmitPG(t *testing.T) {
	p := testdb.Open(t)
	ctx := context.Background()
	s := Service{Pool: p}
	a := testdb.User(t, p, "race-owner", "", nil, charter.Scope{})
	b := testdb.User(t, p, "race-reviewer", "", nil, charter.Scope{})
	sc := Scope{"user", a}
	c, err := s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "k", Content: "race secret"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.ApproveCandidate(ctx, b, c.ID, Approval{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = s.Forget(ctx, b, m.ID, "erase") }()
	go func() {
		defer wg.Done()
		_, errs[1] = s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "other", Content: "race secret"})
	}()
	wg.Wait()
	if errs[0] != nil || (errs[1] != nil && !errors.Is(errs[1], ErrForgotten)) {
		t.Fatal(errs)
	}
	var count int
	if err = p.QueryRow(ctx, `SELECT count(*) FROM memory_candidates WHERE content=$1`, "race secret").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	ts, err := s.ExportTombstones(ctx)
	if err != nil || len(ts) != 1 || !strings.EqualFold(ts[0].ContentHash, hash("race secret")) {
		t.Fatal(ts, err)
	}
}

func TestApplyTombstonesScrubsRestoredRecordsPG(t *testing.T) {
	p := testdb.Open(t)
	ctx := context.Background()
	s := Service{Pool: p}
	a := testdb.User(t, p, "restore-owner", "", nil, charter.Scope{})
	b := testdb.User(t, p, "restore-reviewer", "", nil, charter.Scope{})
	sc := Scope{"project", "restore"}
	c, err := s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "key", Content: "restored secret"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.ApproveCandidate(ctx, b, c.ID, Approval{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "duplicate", Content: "restored secret"})
	if err != nil {
		t.Fatal(err)
	}
	memoryID := m.ID
	tomb := Tombstone{ID: "11111111-1111-4111-8111-111111111111", MemoryID: &memoryID, Scope: sc, Key: "key", ContentHash: hash("restored secret"), ForgottenBy: b, ForgottenAt: time.Now().UTC().Truncate(time.Microsecond)}
	for i := 0; i < 2; i++ {
		if err = s.ApplyTombstones(ctx, b, []Tombstone{tomb}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Recall(ctx, sc); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	var count int
	if err = p.QueryRow(ctx, `SELECT count(*) FROM memory_candidates WHERE id=$1 AND content = '' AND status='blocked_forgotten'`, other.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if _, err = s.SubmitCandidate(ctx, a, Candidate{Scope: sc, Key: "again", Content: "restored secret"}); !errors.Is(err, ErrForgotten) {
		t.Fatal(err)
	}
}

func TestNormalizedHash(t *testing.T) {
	if hash("  cafe\u0301\n  text ") != hash("café text") {
		t.Fatal("normalization differs")
	}
}
func TestConcurrentApprovalPG(t *testing.T) {
	p := testdb.Open(t)
	ctx := context.Background()
	s := Service{Pool: p}
	a := testdb.User(t, p, "approve-race", "", nil, charter.Scope{})
	c, err := s.SubmitCandidate(ctx, a, Candidate{Scope: Scope{"global", "global"}, Key: "race", Content: "value"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	for i := range errs {
		go func(i int) { defer wg.Done(); _, errs[i] = s.ApproveCandidate(ctx, a, c.ID, Approval{}) }(i)
	}
	wg.Wait()
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatal(errs)
	}
}
