package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/ws"
	"github.com/yangguangdijia/warden/core/im"
	"github.com/yangguangdijia/warden/core/im/feishu"
)

type imConfig struct {
	enabled                       bool
	appID, secret, tenant, origin string
}

func loadIMConfig(get func(string) string) (imConfig, error) {
	var c imConfig
	switch get("WARDEN_IM_ENABLED") {
	case "", "false":
		return c, nil
	case "true":
		c.enabled = true
	default:
		return c, errors.New("WARDEN_IM_ENABLED must be true or false")
	}
	c.appID, c.secret = get("WARDEN_IM_APP_ID"), get("WARDEN_IM_APP_SECRET")
	c.tenant, c.origin = get("WARDEN_IM_TENANT"), get("WARDEN_IM_ORIGIN")
	for _, v := range []string{c.appID, c.secret, c.tenant} {
		if v == "" || strings.TrimSpace(v) != v || strings.ContainsAny(v, "\r\n\t ") {
			return imConfig{}, errors.New("invalid or incomplete IM configuration")
		}
	}
	u, err := url.Parse(c.origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(c.origin, "\r\n\t\\ ") {
		return imConfig{}, errors.New("invalid IM origin")
	}
	return c, nil
}

type quietSDKLogger struct{}

func (quietSDKLogger) Debug(context.Context, ...interface{}) {}
func (quietSDKLogger) Info(context.Context, ...interface{})  {}
func (quietSDKLogger) Warn(context.Context, ...interface{})  {}
func (quietSDKLogger) Error(context.Context, ...interface{}) {}

func serveWithIM(ctx context.Context, cancel context.CancelFunc, pool *pgxpool.Pool, c imConfig, serve func(context.Context) error) error {
	adapter, err := feishu.New(c.appID, c.secret, func(context.Context, feishu.Action) error {
		// No trusted identity enrollment is available, so callbacks cannot authorize actions.
		return im.ErrUnavailable
	})
	if err != nil {
		return errors.New("IM adapter initialization failed")
	}
	d := dispatcher.NewEventDispatcher("", "").OnP2CardActionTrigger(adapter.HandleEvent)
	client := ws.NewClient(c.appID, c.secret, ws.WithEventHandler(d), ws.WithLogger(quietSDKLogger{}))
	results := make(chan error, 3)
	go func() { results <- serve(ctx) }()
	go func() {
		if err := client.Start(ctx); err != nil {
			results <- errors.New("IM connection failed")
		} else {
			results <- errors.New("IM connection stopped")
		}
	}()
	go func() {
		intake := im.Intake{Store: im.Store{Pool: pool}, Adapter: adapter, Origin: c.origin, Tenant: c.tenant, SendTimeout: 10 * time.Second, Enabled: true}
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				results <- ctx.Err()
				return
			}
			_, err := intake.PollOne(ctx)
			if err != nil {
				results <- errors.New("IM notification intake failed")
				return
			}
			sent, err := intake.DispatchOne(ctx)
			if err != nil {
				results <- errors.New("IM outbox dispatch failed; reconciliation may be required")
				return
			}
			if sent {
				continue
			}
			select {
			case <-ctx.Done():
				results <- ctx.Err()
				return
			case <-ticker.C:
			}
		}
	}()
	err = <-results
	canceled := ctx.Err() != nil
	cancel()
	// Wait for all goroutines before releasing the database or returning.
	<-results
	<-results
	if canceled {
		return nil
	}
	if err == nil {
		return errors.New("core runtime stopped unexpectedly")
	}
	return fmt.Errorf("core runtime: %w", err)
}
