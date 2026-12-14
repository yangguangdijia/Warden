package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type publicationDB struct {
	mu         sync.Mutex
	id, status string
	terminal   bool
	updateErr  error
	insertErr  error
	calls      []string
}

func (d *publicationDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case strings.Contains(sql, "INSERT INTO sandboxes"):
		d.calls = append(d.calls, "insert")
		if d.insertErr != nil {
			return pgconn.CommandTag{}, d.insertErr
		}
		if d.terminal {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		d.id = args[0].(string)
		d.status = "claiming"
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.Contains(sql, "status='failed'"):
		d.calls = append(d.calls, "failed")
		if d.status == "claiming" {
			d.status = "failed"
		}
		return pgconn.NewCommandTag("UPDATE 1"), nil
	case strings.Contains(sql, "status='running'"):
		d.calls = append(d.calls, "running")
		if !strings.Contains(sql, "status='claiming'") || !strings.Contains(sql, "destroyed_at IS NULL") || !strings.Contains(sql, "finished_at IS NULL") {
			return pgconn.CommandTag{}, errors.New("missing publication guards")
		}
		if d.updateErr != nil {
			return pgconn.CommandTag{}, d.updateErr
		}
		if d.terminal || d.status != "claiming" {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		d.status = "running"
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return pgconn.CommandTag{}, errors.New("unexpected SQL")
}

type publicationProvider struct {
	lifecycleProvider
	db               *publicationDB
	claimErr         error
	entered, release chan struct{}
	wrongID          bool
}

func (p *publicationProvider) Claim(_ context.Context, r sandbox.ClaimRequest) (sandbox.ClaimResult, error) {
	p.db.mu.Lock()
	ok := p.db.id == r.SandboxID && p.db.status == "claiming"
	p.db.mu.Unlock()
	if !ok {
		return sandbox.ClaimResult{}, errors.New("claim before publication")
	}
	p.claim = r
	p.calls = append(p.calls, "claim")
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	if p.wrongID {
		return sandbox.ClaimResult{ID: "wrong"}, nil
	}
	return sandbox.ClaimResult{ID: r.SandboxID}, p.claimErr
}
func TestPublicationProtocolFakeDB(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		claimErr, updateErr, insertErr error
		terminal, wrong                bool
		wantStatus                     string
		wantFinish                     bool
		wantErr                        bool
	}{
		{name: "success", wantStatus: "running"},
		{name: "explicit rejection", claimErr: httpx.Errf(http.StatusBadRequest, "image_not_allowed", "denied"), wantStatus: "failed", wantErr: true},
		{name: "timeout", claimErr: context.DeadlineExceeded, wantStatus: "claiming", wantErr: true},
		{name: "EOF", claimErr: io.EOF, wantStatus: "claiming", wantErr: true},
		{name: "server error", claimErr: httpx.Errf(503, "internal", "failed"), wantStatus: "claiming", wantErr: true},
		{name: "quarantined", claimErr: httpx.Errf(http.StatusConflict, "sandbox_quarantined", "held"), wantStatus: "failed", wantErr: true},
		{name: "unknown 4xx", claimErr: httpx.Errf(409, "conflict", "uncertain"), wantStatus: "claiming", wantErr: true},
		{name: "update failure", updateErr: errors.New("update failed"), wantStatus: "claiming", wantFinish: true, wantErr: true},
		{name: "insert failure", insertErr: errors.New("insert failed"), wantErr: true}, {name: "terminal before insert", terminal: true, wantErr: true},
		{name: "wrong id", wrong: true, wantStatus: "claiming", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &publicationDB{terminal: tc.terminal, updateErr: tc.updateErr, insertErr: tc.insertErr}
			p := &publicationProvider{db: d, claimErr: tc.claimErr, wrongID: tc.wrong}
			out, err := publishSandbox(context.Background(), d, p, &taskCtx{ID: "task", BotID: "bot", Image: "img"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("result %+v err %v", out, err)
			}
			if d.status != tc.wantStatus {
				t.Fatalf("status %q", d.status)
			}
			finished := false
			for _, c := range p.calls {
				if strings.HasPrefix(c, "finish:") {
					finished = true
				}
			}
			if finished != tc.wantFinish {
				t.Fatalf("calls %v", p.calls)
			}
			if !tc.wantErr && out.ID != p.claim.SandboxID {
				t.Fatalf("IDs differ %+v %+v", out, p.claim)
			}
		})
	}
}
func TestPublicationCleanupRaceBarrier(t *testing.T) {
	for _, mode := range []string{"destroyed", "task terminal"} {
		t.Run(mode, func(t *testing.T) {
			d := &publicationDB{}
			p := &publicationProvider{db: d, entered: make(chan struct{}), release: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				_, err := publishSandbox(context.Background(), d, p, &taskCtx{ID: "task", BotID: "bot", Image: "img"})
				done <- err
			}()
			<-p.entered
			d.mu.Lock()
			if mode == "destroyed" {
				d.status = "destroyed"
			} else {
				d.terminal = true
			}
			d.mu.Unlock()
			close(p.release)
			if err := <-done; err == nil {
				t.Fatal("publication succeeded after cleanup")
			}
			if len(p.calls) != 2 || p.calls[1] != "finish:"+p.claim.SandboxID {
				t.Fatalf("rollback calls %v", p.calls)
			}
			if d.status == "running" {
				t.Fatal("resurrected sandbox")
			}
		})
	}
}

func TestPublicationRetryReusesIdentity(t *testing.T) {
	d := &publicationDB{}
	p := &publicationProvider{db: d, claimErr: context.DeadlineExceeded}
	task := &taskCtx{ID: "task", BotID: "bot", Image: "img"}
	if _, err := publishSandbox(context.Background(), d, p, task); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first attempt: %v", err)
	}
	id := d.id
	if id == "" || d.status != "claiming" {
		t.Fatalf("lost preregistration: %s %s", d.id, d.status)
	}
	p.claimErr = nil
	out, err := claimPublishedSandbox(context.Background(), d, p, task, id, true)
	if err != nil || out.ID != id || p.claim.SandboxID != id || d.status != "running" {
		t.Fatalf("retry: %+v %v status %s", out, err, d.status)
	}
	if len(d.calls) != 2 || d.calls[0] != "insert" || d.calls[1] != "running" {
		t.Fatalf("unexpected writes %v", d.calls)
	}
}

func TestRetryClaimQuarantinedSurfacesCode(t *testing.T) {
	d := &publicationDB{id: "sbx-q", status: "claiming"}
	p := &publicationProvider{db: d, claimErr: httpx.Errf(http.StatusConflict, "sandbox_quarantined", "held")}
	_, err := claimPublishedSandbox(context.Background(), d, p, &taskCtx{ID: "task", BotID: "bot", Image: "img"}, "sbx-q", true)
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "sandbox_quarantined" || d.status != "failed" {
		t.Fatalf("err=%v status=%s", err, d.status)
	}
}
