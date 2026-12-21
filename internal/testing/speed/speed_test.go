package speed

import (
	"testing"
	"time"
)

// failed notes an error instead of failing the test.
type failed struct {
	testing.TB
	yes bool
}

func (f *failed) Helper()               {}
func (f *failed) Errorf(string, ...any) { f.yes = true }
func (f *failed) Logf(string, ...any)   {}

func TestCheck(t *testing.T) {
	second := func(n int) time.Duration { return time.Duration(n) * time.Second }
	busy := 0
	for what, c := range map[string]struct {
		took func(n int) time.Duration
		bad  bool
	}{
		"a slow machine":                    {second, false},
		"the square of the length":          {func(n int) time.Duration { return second(n * n) }, true},
		"the square, but within the limit":  {func(n int) time.Duration { return second(n*n) / 100 }, false},
		"busy the first time, then as fast": {func(n int) time.Duration { busy++; return second(n) / time.Duration(busy*busy) }, false},
	} {
		f := &failed{TB: t}
		check(f, what, 5*time.Second, 16, c.took)
		if f.yes != c.bad {
			t.Errorf("%s: an error: %v", what, f.yes)
		}
	}
}
