// Package memlimit tells the Go runtime about the memory limit of the
// cgroup the process runs in (MemoryMax= of the systemd unit).
//
// Go does not read that limit by itself: without it the heap can grow to
// about twice the live data before the garbage collector runs, and the
// kernel kills the process when it crosses the limit. With a soft limit set
// the collector runs earlier instead.
package memlimit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// Apply sets the soft memory limit to 75% of the cgroup limit, unless
// GOMEMLIMIT is set or there is no limit. It returns the limit set (0 when
// none).
func Apply() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	limit := cgroupLimit("/proc/self/cgroup", "/sys/fs/cgroup")
	if limit <= 0 {
		return 0
	}
	soft := limit / 4 * 3
	debug.SetMemoryLimit(soft)
	return soft
}

// cgroupLimit reads memory.max of the process's cgroup (cgroup v2), or
// returns 0.
func cgroupLimit(procCgroup, root string) int64 {
	data, err := os.ReadFile(procCgroup)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.Clean("/"+path), "memory.max"))
		if err != nil {
			return 0
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil { // "max": no limit
			return 0
		}
		return n
	}
	return 0
}
