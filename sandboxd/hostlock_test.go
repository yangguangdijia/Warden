//go:build linux || windows

package sandboxd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestHostLockProcessContention(t *testing.T) {
	if path := os.Getenv("WARDEN_TEST_LOCK_PATH"); path != "" {
		l := NewHostLock(path)
		if err := l.Acquire(); err != nil {
			os.Exit(7)
		}
		if err := l.Release(); err != nil {
			os.Exit(8)
		}
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "daemon.lock")
	l := NewHostLock(path)
	if err := l.Acquire(); err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if err := l.Acquire(); err == nil {
		t.Fatal("reacquiring same lock must fail")
	}
	contender := NewHostLock(path)
	if err := contender.Acquire(); err == nil {
		contender.Release()
		t.Fatal("second lock acquired")
	}
	run := func() error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHostLockProcessContention$")
		cmd.Env = append(os.Environ(), "WARDEN_TEST_LOCK_PATH="+path)
		return cmd.Run()
	}
	if err := run(); err == nil {
		t.Fatal("another process acquired held lock")
	} else if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 7 {
		t.Fatalf("unexpected child error: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatalf("another process failed to acquire released lock: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
}

func TestHostLockInvalidPath(t *testing.T) {
	if err := NewHostLock("").Acquire(); err == nil {
		t.Fatal("empty path accepted")
	}
	if err := NewHostLock(filepath.Join(t.TempDir(), "missing", "lock")).Acquire(); err == nil {
		t.Fatal("missing directory accepted")
	}
}
