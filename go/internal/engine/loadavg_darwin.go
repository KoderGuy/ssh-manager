//go:build darwin

package engine

import (
	"encoding/binary"
	"fmt"
	"math"
	"runtime"

	"golang.org/x/sys/unix"
)

// systemLoadPct returns the 1-minute OS load average normalized to logical CPU cores
// as an integer percentage (e.g. 50 means 50% of available cores).
func systemLoadPct() (int, error) {
	raw, err := unix.SysctlRaw("vm.loadavg")
	if err != nil {
		return 0, fmt.Errorf("sysctl vm.loadavg: %w", err)
	}
	// struct loadavg on darwin/arm64 & darwin/amd64:
	//   uint32 ldavg[3]; (12 bytes)
	//   [padding to 8-byte alignment if 64-bit long] -> offset 16: int64/uint64 fscale
	// On 64-bit darwin, sizeof(struct loadavg) == 24: ldavg[0..2] at 0,4,8; fscale at 16.
	if len(raw) < 20 {
		return 0, fmt.Errorf("unexpected vm.loadavg size %d", len(raw))
	}
	ld0 := binary.LittleEndian.Uint32(raw[0:4])
	var fscale uint64
	if len(raw) >= 24 {
		fscale = binary.LittleEndian.Uint64(raw[16:24])
	} else {
		fscale = uint64(binary.LittleEndian.Uint32(raw[12:16]))
	}
	if fscale == 0 {
		fscale = 2048
	}
	load1 := float64(ld0) / float64(fscale)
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
