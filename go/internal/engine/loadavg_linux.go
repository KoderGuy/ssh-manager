//go:build linux

package engine

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// systemLoadPct returns the 1-minute OS load average normalized to logical CPU cores
// as an integer percentage.
func systemLoadPct() (int, error) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, fmt.Errorf("read /proc/loadavg: %w", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty /proc/loadavg")
	}
	load1, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/loadavg: %w", err)
	}
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	pct := int(math.Round((load1 / float64(cpus)) * 100.0))
	if pct < 0 {
		pct = 0
	}
	return pct, nil
}
