package sandboxd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	sandboxapi "github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Provider struct{ client *httpx.Client }

func NewProvider(client *httpx.Client) *Provider { return &Provider{client: client} }

var (
	_ sandboxapi.SandboxProvider = (*Provider)(nil)
	_ sandboxapi.Purger          = (*Provider)(nil)
)

func (p *Provider) Claim(ctx context.Context, req sandboxapi.ClaimRequest) (out sandboxapi.ClaimResult, err error) {
	err = p.client.Do(ctx, "POST", "/v1/sandboxes", req, &out)
	if err == nil && out.ID == "" {
		err = fmt.Errorf("sandboxd returned an empty sandbox ID")
	}
	return
}
func (p *Provider) Exec(ctx context.Context, id string, req sandboxapi.ExecRequest) (out sandboxapi.ExecResult, err error) {
	err = p.client.Do(ctx, "POST", path(id)+"/exec", req, &out)
	return
}
func path(id string) string { return "/v1/sandboxes/" + url.PathEscape(id) }
func (p *Provider) Archive(ctx context.Context, id, dir string, archive io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, "PUT", p.client.Base+path(id)+"/archive?dir="+url.QueryEscape(dir), archive)
	if err != nil {
		return err
	}
	httpx.SetTraceHeader(req)
	req.Header.Set("Authorization", "Bearer "+p.client.Token)
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("写入沙箱失败: %s", strings.TrimSpace(string(b)))
	}
	return nil
}
func (p *Provider) Pause(ctx context.Context, id string) error {
	return p.client.Do(ctx, "POST", path(id)+"/pause", nil, nil)
}
func (p *Provider) Resume(ctx context.Context, id string) error {
	return p.client.Do(ctx, "POST", path(id)+"/resume", nil, nil)
}
func (p *Provider) Finish(ctx context.Context, id string) (out sandboxapi.FinishResult, err error) {
	err = p.client.Do(ctx, "DELETE", path(id), nil, &out)
	return
}
func (p *Provider) Reconcile(ctx context.Context) error {
	return p.client.Do(ctx, "POST", "/v1/reconcile", nil, nil)
}
func (p *Provider) List(ctx context.Context) (out map[string]any, err error) {
	err = p.client.Do(ctx, "GET", "/v1/sandboxes", nil, &out)
	return
}

func (p *Provider) Purge(ctx context.Context, id string, req sandboxapi.PurgeRequest) (out sandboxapi.PurgeResult, err error) {
	err = p.client.Do(ctx, "POST", path(id)+"/purge", req, &out)
	return
}
