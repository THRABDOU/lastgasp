//go:build !linux && !windows

package capture

import (
	"errors"
	"os"
)

func lockDirectory(*os.File) error {
	return errors.New("capture: rolling disk locking is unavailable on this platform")
}
