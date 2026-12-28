// Package platform tunes the runtime for a low-impact run and exposes the few
// host facts that differ between Windows and Linux.
package platform

import (
	"runtime"
	"runtime/debug"
)

// MemoryLimit is the soft heap ceiling handed to the GC. Collectors are written
// to stay far below it; the limit only exists so a bug degrades into slower GC
// instead of exhausting the host's memory.
const MemoryLimit = 256 << 20

// Init caps CPU use and tells the GC to favour memory over throughput.
func Init() {
	if n := runtime.NumCPU(); n > 2 {
		runtime.GOMAXPROCS(2)
	}
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(MemoryLimit)
}
