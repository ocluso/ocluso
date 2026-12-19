package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func openItems(t *testing.T) []alerts.Item {
	t.Helper()
	s, err := alerts.Load(alertsFile())
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		return nil
	}
	return s.Items
}

// The Touch ID helper's refusals in the system log become one alert per
// program, each line counted once.
func TestTouchIDRefusalAlert(t *testing.T) {
	a, _, _ := testApp(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	// As `log show --style ndjson` gives it (seen on macOS 26), shortened.
	line := func(at time.Time, category, msg string) string {
		return `{"messageType":"Error","eventType":"logEvent","formatString":"refused not-ocluso pid=%{public}d path=%{public}s","userID":501,` +
			`"subsystem":"dev.ocluso","category":"` + category + `","processImagePath":"\/Applications\/Ocluso.app\/Contents\/MacOS\/ocluso-touch-id",` +
			`"timestamp":"` + at.Format("2006-01-02 15:04:05.000000-0700") + `","eventMessage":"` + msg + `","processID":441}`
	}
	log := strings.Join([]string{
		line(now.Add(-25*time.Hour), "touch-id", `refused not-ocluso pid=1 path=\/tmp\/too-old`),
		line(now.Add(-2*time.Hour), "touch-id", `refused not-ocluso pid=439 path=\/tmp\/evil tool`),
		line(now.Add(-time.Hour), "touch-id", `refused not-ocluso pid=440 path=\/tmp\/evil tool`),
		line(now.Add(-time.Hour), "other", `refused not-ocluso pid=9 path=\/tmp\/elsewhere`),
		line(now.Add(-time.Hour), "touch-id", `something else`),
		line(now.Add(-time.Minute), "touch-id", `refused not-ocluso pid=12 path=\/tmp\/x‮\u0007y`),
		line(now.Add(-time.Minute), "touch-id", `refused not-ocluso pid=13 path=`),
		line(now.Add(time.Second), "touch-id", `refused not-ocluso pid=14 path=\/tmp\/next`),
		`{"count":7,"finished":1}`,
	}, "\n")
	var asked []time.Time
	old := touchIDLog
	t.Cleanup(func() { touchIDLog = old })
	touchIDLog = func(since time.Time) ([]byte, error) { asked = append(asked, since); return []byte(log), nil }

	a.sweep(true)
	items := openItems(t)
	if len(items) != 3 {
		t.Fatalf("want 3 alerts, got %+v", items)
	}
	evil, odd, gone := items[0], items[1], items[2]
	if evil.Kind != "touch-id" || evil.From != "/tmp/evil tool" || evil.Count != 2 || !evil.Happened.Equal(now.Add(-2*time.Hour)) || !evil.At.Equal(now) {
		t.Errorf("evil: %+v", evil)
	}
	if got := alertLine(evil); got != "A program that isn't ocluso tried to open a Touch ID key: /tmp/evil tool, at "+now.Add(-2*time.Hour).Local().Format("2 Jan 15:04")+", 2 times" {
		t.Errorf("line: %q", got)
	}
	if odd.From != "/tmp/xy" {
		t.Errorf("not cleaned: %q", odd.From)
	}
	if gone.From != "a program that had already ended" {
		t.Errorf("no path: %+v", gone)
	}
	// The next read starts where this one did; a later line is read then, once.
	now = now.Add(time.Minute)
	a.sweep(true)
	if items = openItems(t); len(items) != 4 || items[3].From != "/tmp/next" {
		t.Fatalf("second read: %+v", items)
	}
	if len(asked) != 2 || !asked[0].Equal(now.Add(-time.Minute-24*time.Hour)) || !asked[1].Equal(now.Add(-time.Minute)) {
		t.Errorf("read from %v", asked)
	}
	// A failed read is tried again from the same place.
	touchIDLog = func(since time.Time) ([]byte, error) {
		asked = append(asked, since)
		return nil, os.ErrDeadlineExceeded
	}
	now = now.Add(time.Minute)
	a.sweep(true)
	a.sweep(true)
	if !asked[2].Equal(asked[3]) {
		t.Errorf("after a failure: %v", asked)
	}
}

// A guard that goes or changes is told once; what ocluso does itself is not.
func TestProtectionChangeAlert(t *testing.T) {
	a, _, _ := testApp(t)
	home := os.Getenv("HOME")
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("ZDOTDIR", home)
	old := touchIDLog
	t.Cleanup(func() { touchIDLog = old })
	touchIDLog = func(time.Time) ([]byte, error) { return nil, nil }
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	hook := func(matcher string) string {
		return `{"model":"x","hooks":{"PreToolUse":[{"matcher":"` + matcher + `","hooks":[{"type":"command","command":"'/opt/ocluso' hook claude-pre-tool-use"}]}]}}`
	}
	zshrc := filepath.Join(home, ".zshrc")
	block := "# >>> ocluso >>> (added by `ocluso setup`; remove with `ocluso teardown`)\n[ -r x ] && . x\n# <<< ocluso <<<\n"
	write(settings, hook("*"))
	write(zshrc, "alias l=ls\n"+block)
	if err := a.update(func(f *store.File) error { f.Settings.ExtraShims = []string{"tofu"}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := a.ownChange(nil, func() error {
		_, _, err := shims.Sync(config.ShimDir(), "/opt/ocluso", []string{"tofu"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := func(n int, why ...string) {
		t.Helper()
		a.sweep(true)
		items := openItems(t)
		if len(items) != n {
			t.Fatalf("want %d alerts, got %+v", n, items)
		}
		for i, w := range why {
			if it := items[n-len(why)+i]; it.Kind != "protection" || it.Why != w {
				t.Errorf("alert %d: %+v, want %q", i, it, w)
			}
		}
	}
	want(0)
	write(settings, `{"model":"y"}`) // the user's own settings change too
	write(zshrc, "alias l=ls\n")
	want(2, "The ocluso block in your shell file was removed", "Claude Code's guard hook was removed")
	if it := openItems(t)[1]; it.File != "~/.claude/settings.json" || it.Happened.IsZero() {
		t.Errorf("where and when: %+v", it)
	}
	want(2)                    // once per change
	write(settings, hook("*")) // back again is no news
	want(2)
	write(settings, hook("Read")) // the guard no longer sees Bash
	want(3, "Claude Code's guard hook was changed")
	write(filepath.Join(config.ShimDir(), "tofu"), "#!/bin/sh\nexec /usr/bin/tofu \"$@\"\n")
	want(4, "The shim that hands keys to tofu was changed")
	if got := alertLine(openItems(t)[3]); !strings.HasPrefix(got, "The shim that hands keys to tofu was changed (~/conf/shims/tofu), at ") {
		t.Errorf("line: %q", got)
	}
	// What ocluso changes itself, as setup and teardown do.
	if err := a.ownChange(nil, func() error {
		write(settings, `{}`)
		write(zshrc, "")
		return os.Remove(filepath.Join(config.ShimDir(), "tofu"))
	}); err != nil {
		t.Fatal(err)
	}
	want(4)
}
