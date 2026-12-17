package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type mockIMIntake struct {
	states   []string
	attempts chan int
	start    <-chan struct{}
	release  <-chan struct{}
}

func (m *mockIMIntake) PollOne(context.Context) (bool, error) { return false, nil }

func (m *mockIMIntake) DispatchReceiptOne(context.Context) (bool, error) { return false, nil }

func (m *mockIMIntake) DispatchOne(context.Context) (bool, error) {
	for i, state := range m.states {
		if state != "pending" {
			continue
		}
		m.states[i] = "uncertain"
		if i == 0 {
			<-m.start
			m.attempts <- i
			return true, errors.New("provider error containing a secret")
		}
		m.attempts <- i
		<-m.release
		m.states[i] = "sent"
		return true, nil
	}
	return false, nil
}

func TestIMWorkerIsolatesDeliveryFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start, release := make(chan struct{}), make(chan struct{})
	intake := &mockIMIntake{states: []string{"pending", "pending"}, attempts: make(chan int, 2), start: start, release: release}
	requests := make(chan chan int)
	ready := make(chan struct{})
	serve := func(ctx context.Context) error {
		handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		close(ready)
		for {
			select {
			case response := <-requests:
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
				response <- w.Code
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	connectionStopped := make(chan struct{})
	connection := func(ctx context.Context) error {
		<-ctx.Done()
		close(connectionStopped)
		return ctx.Err()
	}
	done := make(chan error, 1)
	go func() {
		done <- superviseIM(ctx, cancel, serve, connection, func(ctx context.Context) error {
			return runIMWorker(ctx, intake, time.Hour)
		})
	}()
	<-ready
	request := func() {
		t.Helper()
		response := make(chan int, 1)
		select {
		case requests <- response:
		case <-time.After(5 * time.Second):
			t.Fatal("serve unavailable")
		}
		select {
		case code := <-response:
			if code != http.StatusOK {
				t.Fatalf("HTTP status = %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no HTTP response")
		}
	}
	request()
	close(start)
	for want := 0; want < 2; want++ {
		select {
		case got := <-intake.attempts:
			if got != want {
				t.Fatalf("attempt = %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not attempt independent delivery")
		}
	}
	request()
	close(release)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervisor after cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor did not stop")
	}
	select {
	case <-connectionStopped:
	default:
		t.Fatal("supervisor returned before connection stopped")
	}
	if intake.states[0] != "uncertain" || intake.states[1] != "sent" || len(intake.attempts) != 0 {
		t.Fatalf("states = %v, extra attempts = %d", intake.states, len(intake.attempts))
	}
}

func TestIMConfig(t *testing.T) {
	valid := map[string]string{"WARDEN_IM_ENABLED": "true", "WARDEN_IM_APP_ID": "app", "WARDEN_IM_APP_SECRET": "secret", "WARDEN_IM_TENANT": "tenant", "WARDEN_IM_ORIGIN": "https://example.com"}
	tests := []struct {
		name, key, value       string
		wantEnabled, wantError bool
	}{
		{"enabled", "", "", true, false},
		{"default disabled", "WARDEN_IM_ENABLED", "", false, false},
		{"explicit disabled", "WARDEN_IM_ENABLED", "false", false, false},
		{"bad flag", "WARDEN_IM_ENABLED", "yes", false, true},
		{"missing secret", "WARDEN_IM_APP_SECRET", "", false, true},
		{"missing tenant", "WARDEN_IM_TENANT", "", false, true},
		{"http origin", "WARDEN_IM_ORIGIN", "http://example.com", false, true},
		{"origin path", "WARDEN_IM_ORIGIN", "https://example.com/", false, true},
		{"origin credentials", "WARDEN_IM_ORIGIN", "https://user@example.com", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := make(map[string]string)
			for k, v := range valid {
				vars[k] = v
			}
			if tt.key != "" {
				vars[tt.key] = tt.value
			}
			c, err := loadIMConfig(func(k string) string { return vars[k] })
			if (err != nil) != tt.wantError || c.enabled != tt.wantEnabled {
				t.Fatalf("enabled=%v error=%v", c.enabled, err)
			}
		})
	}
}

func TestReceiptSinksAddFeishuOnlyWhenEnabled(t *testing.T) {
	// 站内通知与外部通知渠道始终在；飞书只在启用 IM 时加入。
	if got := receiptSinks(imConfig{}); len(got) != 2 {
		t.Fatalf("disabled IM sinks = %d, want in-app and notify channels", len(got))
	}
	got := receiptSinks(imConfig{enabled: true, tenant: "t", origin: "https://warden.example"})
	if len(got) != 3 {
		t.Fatalf("enabled IM sinks = %d, want 3", len(got))
	}
}

type receiptOnlyIntake struct{ calls chan struct{} }

func (receiptOnlyIntake) PollOne(context.Context) (bool, error)     { return false, nil }
func (receiptOnlyIntake) DispatchOne(context.Context) (bool, error) { return false, nil }
func (r receiptOnlyIntake) DispatchReceiptOne(context.Context) (bool, error) {
	select {
	case r.calls <- struct{}{}:
	default:
	}
	return true, errors.New("provider error")
}

func TestIMWorkerDispatchesReceiptsAndToleratesUncertainSend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	intake := receiptOnlyIntake{calls: make(chan struct{}, 1)}
	done := make(chan error, 1)
	go func() { done <- runIMWorker(ctx, intake, time.Millisecond) }()
	select {
	case <-intake.calls:
	case <-time.After(5 * time.Second):
		t.Fatal("receipt dispatch never called")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("worker error = %v", err)
	}
}
