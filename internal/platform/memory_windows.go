package platform

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func MemoryMiB() uint64 {
	var kib uint64
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetPhysicallyInstalledSystemMemory")
	ok, _, _ := proc.Call(uintptr(unsafe.Pointer(&kib)))
	if ok == 0 {
		return 0
	}
	return kib >> 10
}
