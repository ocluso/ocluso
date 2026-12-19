//go:build !darwin

package cli

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// upTime is a clock that only counts up, also while the machine sleeps, from boot.
func upTime() (time.Duration, bool) {
	if testEnv("OCLUSO_TEST_UPTIME") {
		if d, err := time.ParseDuration(os.Getenv("OCLUSO_TEST_UPTIME")); err == nil {
			return d, true
		}
	}
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0, false
	}
	return time.Duration(ts.Nano()), true
}
