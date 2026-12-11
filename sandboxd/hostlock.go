package sandboxd

import (
	"fmt"
	"os"
	"sync"
)

// HostLocker protects startup recovery against another daemon in the same lock domain.
type HostLocker interface {
	Acquire() error
	Release() error
}

type hostLock struct {
	mu   sync.Mutex
	path string
	file *os.File
}

// NewHostLock returns a nonblocking lock held until Release or process exit.
func NewHostLock(path string) HostLocker { return &hostLock{path: path} }

func (l *hostLock) Acquire() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return fmt.Errorf("host lock %q already acquired", l.path)
	}
	if l.path == "" {
		return fmt.Errorf("host lock path is empty")
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open host lock %q: %w", l.path, err)
	}
	if err := lockHostFile(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("acquire host lock %q: %w", l.path, err)
	}
	l.file = f
	return nil
}

func (l *hostLock) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	// Closing the handle also releases the kernel lock, even if explicit unlock fails.
	err := unlockHostFile(l.file)
	closeErr := l.file.Close()
	l.file = nil
	if err != nil {
		return fmt.Errorf("release host lock %q: %w", l.path, err)
	}
	if closeErr != nil {
		return fmt.Errorf("close host lock %q: %w", l.path, closeErr)
	}
	return nil
}
