//go:build !linux && !windows

package store

import "errors"

func freeBytes(string) (uint64, error) {
	return 0, errors.New("free space measurements are unavailable on this platform")
}
