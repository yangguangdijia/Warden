package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/yangguangdijia/warden/core/notify"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	"github.com/larksuite/oapi-sdk-go/v3/ws"
	"github.com/yangguangdijia/warden/core/im"
	"github.com/yangguangdijia/warden/core/im/feishu"
	"github.com/yangguangdijia/warden/core/tasks"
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

type imWorkerIntake interface {
	PollOne(context.Context) (bool, error)
	DispatchOne(context.Context) (bool, error)
	DispatchReceiptOne(context.Context) (bool, error)
}

// receiptSinks returns the terminal-receipt fan-out for this instance. Feishu is
// added only when IM is explicitly enabled; approved destinations are checked per receipt.
func receiptSinks(c imConfig) []tasks.DeliverySink {
	sinks := []tasks.DeliverySink{tasks.NotificationSink{}, notify.ReceiptSink{}}
	if c.enabled {
		sinks = append(sinks, im.ReceiptSink{Tenant: c.tenant, Origin: c.origin, Enabled: true})
	}
	return sinks
}

func runIMWorker(ctx context.Context, intake imWorkerIntake, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := intake.PollOne(ctx); err != nil {
			return errors.New("IM notification intake failed")
		}
		claimed, err := intake.DispatchOne(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !claimed {
				return errors.New("IM outbox dispatch failed")
			}
			slog.Warn("IM outbox dispatch failed; reconciliation may be required")
		}
		receipt, err := intake.DispatchReceiptOne(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !receipt {
				return errors.New("IM receipt dispatch failed")
			}
			// The row stays uncertain; it is never resent automatically.
			slog.Warn("IM receipt dispatch failed; reconciliation may be required")
		}
		if claimed || receipt {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func serveWithIM(ctx context.Context, cancel context.CancelFunc, pool *pgxpool.Pool, c imConfig, serve func(context.Context) error) error {
	adapter, err := feishu.New(c.appID, c.secret, func(context.Context, feishu.Action) error {
		// No trusted identity enrollment is available, so callbacks cannot authorize actions.
		return im.ErrUnavailable
	})
	if err != nil {
		return errors.New("IM adapter initialization failed")
	}
	tasks := im.TaskIntake{Store: im.Store{Pool: pool}, Adapter: adapter, Origin: c.origin, Tenant: c.tenant, SendTimeout: 10 * time.Second, Enabled: true}
	d := dispatcher.NewEventDispatcher("", "").OnP2CardActionTrigger(adapter.HandleEvent).
		OnP2MessageReceiveV1(func(ctx context.Context, e *larkim.P2MessageReceiveV1) error {
			// "/任务 描述" from a bound user creates a requirement draft and replies with a Web link.
			err := adapter.HandleMessage(ctx, e, func(ctx context.Context, m feishu.Message) error {
				_, err := tasks.HandleMessage(ctx, im.TaskMessage{Tenant: m.TenantKey, EventID: m.EventID, OpenID: m.OpenID, ChatID: m.ChatID,
					ChatType: m.ChatType, MessageID: m.MessageID, Text: m.Text, MentionedBot: m.MentionedBot})
				return err
			})
			if err != nil && !errors.Is(err, im.ErrUnbound) && !errors.Is(err, im.ErrUnavailable) {
				slog.Warn("IM task message handling failed")
			}
			return nil
		})
	client := ws.NewClient(c.appID, c.secret, ws.WithEventHandler(d), ws.WithLogger(quietSDKLogger{}))
	intake := im.Intake{Store: im.Store{Pool: pool}, Adapter: adapter, Origin: c.origin, Tenant: c.tenant, SendTimeout: 10 * time.Second, Enabled: true}
	return superviseIM(ctx, cancel, serve, func(ctx context.Context) error {
		if err := client.Start(ctx); err != nil {
			return errors.New("IM connection failed")
		}
		return errors.New("IM connection stopped")
	}, func(ctx context.Context) error {
		return runIMWorker(ctx, intake, 2*time.Second)
	})
}

func superviseIM(ctx context.Context, cancel context.CancelFunc, serve, connection, worker func(context.Context) error) error {
	results := make(chan error, 3)
	go func() { results <- serve(ctx) }()
	go func() { results <- connection(ctx) }()
	go func() { results <- worker(ctx) }()
	err := <-results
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
