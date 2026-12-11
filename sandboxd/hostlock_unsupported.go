//go:build !linux && !windows

package sandboxd

import (
	"errors"
	"os"
)

func lockHostFile(*os.File) error { return errors.New("host locking is unsupported on this platform") }
func unlockHostFile(*os.File) error {
	return errors.New("host locking is unsupported on this platform")
}
