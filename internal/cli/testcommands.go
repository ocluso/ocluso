//go:build testkeyring

package cli

import (
	"os"
	"strconv"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
)

// Compiled only for the end-to-end tests: joinRepo and repoNeeds are called
// from plain `ocluso`, not from a command of their own.
func init() {
	managedClaude = func() string { return os.Getenv("OCLUSO_TEST_MANAGED_CLAUDE") } // not this machine's
	// The stand-in clients live in a temporary folder, which is refused otherwise.
	testClientDir = func() string { return os.Getenv("OCLUSO_TEST_KUBE_CLIENTS") }
	testToolDir = func() string { return os.Getenv("OCLUSO_TEST_TOOLS") } // the same for the programs that get keys
	if u := os.Getenv("OCLUSO_TEST_GITHUB"); u != "" {
		githubAPI = func() string { return u }
	}
	checks.TestAPI = os.Getenv("OCLUSO_TEST_API")
	if d, err := time.ParseDuration(os.Getenv("OCLUSO_TEST_APPROVE_WAIT")); err == nil {
		approveTimes = func() (time.Duration, time.Duration) { return d, 100 * time.Millisecond }
	}
	awsAPI = func() string { return os.Getenv("OCLUSO_TEST_AWS") }
	if u := os.Getenv("OCLUSO_TEST_TAILSCALE"); u != "" {
		tailscaleAPI = func() string { return u }
	}
	if u := os.Getenv("OCLUSO_TEST_CLOUDFLARE"); u != "" {
		cloudflareAPI = func() string { return u }
	}
	if d := os.Getenv("OCLUSO_TEST_WATCH_DIR"); d != "" { // the keychain watch's root folder, made up
		keychainWatchDir = func() string { return d }
	}
	if u := os.Getenv("OCLUSO_TEST_GITHUB_WEB"); u != "" {
		githubWeb = func() string { return u }
	}
	if u := os.Getenv("OCLUSO_TEST_GITLAB"); u != "" {
		gitlabWeb = func() string { return u }
	}
	signInPoll = 20 * time.Millisecond
	// A browser is never opened: the page is noted in a file, if one is named.
	openPage = func(url string) error {
		if f := os.Getenv("OCLUSO_TEST_OPENED"); f != "" {
			return os.WriteFile(f, []byte(url+"\n"), 0o600)
		}
		return nil
	}
	replaceWait = []time.Duration{0, 30 * time.Millisecond, 30 * time.Millisecond}
	// Only what the test started, never this machine's programs.
	testProcRoot = func() int {
		n, err := strconv.Atoi(os.Getenv("OCLUSO_TEST_PROCS_UNDER"))
		if err != nil {
			return 0
		}
		return n
	}
	testCommands = map[string]func(*App) error{
		"_join": func(a *App) error {
			did, err := a.joinRepo(".")
			if !did && err == nil {
				a.printf("nothing new\n")
			}
			return err
		},
		// What the broker's daemon decides. The tests are often run by an agent, which
		// can't start one.
		"_broker-human": func(a *App) error { return a.brokerMay("human", "DB_PROD", false, false) },
		"_broker-agent": func(a *App) error { return a.brokerMay("claude-code", "DB_PROD", false, false) },
		"_broker-apart": func(a *App) error { return a.brokerMay("unverified", "DB_PROD", true, false) },
		"_broker-other": func(a *App) error { return a.brokerMay("claude-code", "DB_PROD", false, true) },
		"_needs":        func(a *App) error { a.printf("%v\n", a.repoNeeds(".")); return nil },
	}
}
