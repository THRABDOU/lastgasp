package watch

import (
	"time"

	"golang.org/x/sys/windows"
)

var tickCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

func bootDuration() (time.Duration, bool) {
	ms, _, _ := tickCount.Call()
	return time.Duration(ms) * time.Millisecond, true
}
