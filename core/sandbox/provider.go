// Package sandbox defines the gateway's sandbox runtime boundary.
package sandbox

import (
	"context"
	"io"
)

type Limits struct {
	MemoryMB   int     `json:"memoryMB"`
	CPUs       float64 `json:"cpus"`
	Pids       int     `json:"pids"`
	TmpMB      int     `json:"tmpMB"`
	MaxSeconds int     `json:"maxSeconds"`
}
type ClaimRequest struct {
	SandboxID string `json:"sandboxId,omitempty"`
	TaskID    string `json:"taskId"`
	BotID     string `json:"botId"`
	Image     string `json:"image"`
	Limits    Limits `json:"limits"`
}
type ClaimResult struct {
	ID     string `json:"id"`
	Limits Limits `json:"limits"`
}
type ExecRequest struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeoutSec"`
	Actor      string `json:"actor"`
}
type ExecResult struct {
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int    `json:"durationMs"`
	TimedOut   bool   `json:"timedOut"`
	Truncated  bool   `json:"truncated"`
	Redacted   bool   `json:"redacted"`
	Cast       string `json:"cast"`
}
type FinishResult struct {
	Files []string `json:"files"`
}

// SandboxProvider owns runtime operations; callers retain persistence and policy responsibilities.
type SandboxProvider interface {
	Claim(context.Context, ClaimRequest) (ClaimResult, error)
	Exec(context.Context, string, ExecRequest) (ExecResult, error)
	Archive(context.Context, string, string, io.Reader) error
	Pause(context.Context, string) error
	Resume(context.Context, string) error
	Finish(context.Context, string) (FinishResult, error)
	List(context.Context) (map[string]any, error)
	Reconcile(context.Context) error
}

// PurgeRequest is an administrator-confirmed release of quarantined resources.
type PurgeRequest struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

// PurgeResult reports what a purge removed.
type PurgeResult struct {
	ContainerUID  string `json:"containerUid"`
	VolumeRemoved bool   `json:"volumeRemoved"`
}

// Purger is implemented by providers that can release quarantined sandboxes.
type Purger interface {
	Purge(context.Context, string, PurgeRequest) (PurgeResult, error)
}
