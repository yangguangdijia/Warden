package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestDoctorOutputAndFailure(t *testing.T) {
	t.Setenv("WARDEN_DATABASE_URL", "")
	t.Setenv("WARDEN_BROKER_KEY", "")
	t.Setenv("WARDEN_MODELS", "")
	t.Setenv("WARDEN_MODEL_CONFIG_KEY", "")
	var out bytes.Buffer
	if err := runDoctor(context.Background(), []string{"-json"}, &out); err == nil {
		t.Fatal("missing failure exit")
	}
	var report struct {
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Checks) != 9 {
		t.Fatalf("invalid report: %v, %s", err, out.String())
	}
	if report.Checks[3].Name != "admin_account" || report.Checks[3].Status != "skip" {
		t.Fatalf("admin_account must be skipped without a database: %+v", report.Checks[3])
	}
	out.Reset()
	if err := runDoctor(context.Background(), nil, &out); err == nil {
		t.Fatal("missing failure exit")
	}
	if !strings.Contains(out.String(), "CHECK") || !strings.Contains(out.String(), "database") {
		t.Fatalf("invalid text report: %s", out.String())
	}
}

func TestSupportBundleRejectsBadLimit(t *testing.T) {
	if err := runSupportBundle(context.Background(), []string{"-audit-limit", "0"}, &bytes.Buffer{}); err == nil {
		t.Fatal("invalid audit limit accepted")
	}
}
