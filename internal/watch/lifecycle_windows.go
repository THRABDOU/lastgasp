package watch

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var tickCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")
var awakeTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// Unbiased interrupt time excludes sleep. The Windows performance counter
// used by Go's monotonic clock can advance while the machine is suspended.
func awakeDuration(fallback time.Duration) time.Duration {
	var ticks uint64
	ok, _, _ := awakeTime.Call(uintptr(unsafe.Pointer(&ticks)))
	if ok == 0 {
		return fallback
	}
	return time.Duration(ticks) * 100
}

func bootDuration() (time.Duration, bool) {
	ms, _, _ := tickCount.Call()
	return time.Duration(ms) * time.Millisecond, true
}
