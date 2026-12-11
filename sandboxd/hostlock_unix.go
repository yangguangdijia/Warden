//go:build linux

package sandboxd

import (
	"os"
	"syscall"
)

func lockHostFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
func unlockHostFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
