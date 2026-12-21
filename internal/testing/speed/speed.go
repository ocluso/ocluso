// Package speed is for tests that hold a scan to time that grows with the
// length of its text, not with the square of it.
package speed

import (
	"testing"
	"time"
)

// Check runs run on n bytes. Over the limit is an error only if the time also
// grows too fast: a CI machine can be 60 times slower than a laptop for
// minutes, and no limit in seconds holds there and still means something.
func Check(t testing.TB, what string, limit time.Duration, n int, run func(n int)) {
	t.Helper()
	check(t, what, limit, n, func(n int) time.Duration {
		start := time.Now()
		run(n)
		return time.Since(start)
	})
}

func check(t testing.TB, what string, limit time.Duration, n int, timed func(n int) time.Duration) {
	t.Helper()
	d := timed(n)
	if d <= limit {
		return
	}
	// 4 times the text: 4 times as long is fine, 16 times is the square.
	// Measured again on both sides, since the machine may have been busy once.
	small := min(timed(n/4), timed(n/4))
	if d = min(d, timed(n)); d > limit && d > 8*small {
		t.Errorf("%s took %s, and %s for a quarter of it", what, d, small)
		return
	}
	t.Logf("%s took %s, and %s for a quarter of it: a slow machine", what, d, small)
}
