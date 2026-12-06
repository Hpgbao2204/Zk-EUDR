// Package bench holds helpers shared by the benchmark commands.
package bench

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"
)

// PeakRSSMB returns the peak resident set size of this process (VmHWM) in MiB.
func PeakRSSMB() float64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "VmHWM:") {
			fs := strings.Fields(sc.Text())
			kb, _ := strconv.ParseFloat(fs[1], 64)
			return kb / 1024
		}
	}
	return -1
}

// Ms returns the milliseconds since t.
func Ms(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }
