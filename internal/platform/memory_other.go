//go:build !windows && !linux

package platform

func MemoryMiB() uint64 { return 0 }
