package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

var overSSH = agent.Where{SSH: true, How: "ssh", Addr: "192.0.2.7"}

// remoteApp is a person's ocluso with keys GH, NPM and a Touch ID key PROD,
// at the Mac or in an SSH session, and Touch ID as the test says.
func remoteApp(t *testing.T, w agent.Where, touch bool, answer error) (*App, *strings.Builder) {
	t.Helper()
	a, _, _ := testApp(t)
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	a.came = &w
	if err := a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "GH"})
		f.Put(&store.Token{Name: "NPM"})
		f.Put(&store.Token{Name: "PROD", Store: touchid.StoreName})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	asked := &strings.Builder{}
	canAsk, confirm := remoteCanAsk, remoteConfirm
	remoteCanAsk = func() bool { return touch }
	remoteConfirm = func(_ *App, title, _ string) error { asked.WriteString(title + "\n"); return answer }
	t.Cleanup(func() { remoteCanAsk, remoteConfirm = canAsk, confirm })
	return a, asked
}

func remoteKey(t *testing.T, name string) (*store.File, *store.Token) {
	t.Helper()
	f, err := store.Load(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	return f, f.Get(name)
}

func TestRemoteMode(t *testing.T) {
	f := &store.File{}
	for _, c := range []struct {
		t       store.Token
		setting string
		mode    string
		why     string
	}{
		{store.Token{Name: "A"}, "", remoteAlert, "default"},
		{store.Token{Name: "A"}, store.RemoteRefuse, store.RemoteRefuse, "setting"},
		{store.Token{Name: "A", Remote: store.RemoteAllow}, store.RemoteRefuse, store.RemoteAllow, "mark"}, // the key's own mark wins
		{store.Token{Name: "A", Remote: store.RemoteRefuse}, "", store.RemoteRefuse, "mark"},
		{store.Token{Name: "A", Store: touchid.StoreName, Remote: store.RemoteAllow}, "", store.RemoteRefuse, "touch-id"},
		{store.Token{Name: "A", Level: store.LevelAsk}, "", store.RemoteRefuse, "touch-id"},
	} {
		f.Settings.Remote = c.setting
		if mode, why := remoteMode(f, &c.t); mode != c.mode || why != c.why {
			t.Errorf("%+v, setting %q: %s (%s)", c.t, c.setting, mode, why)
		}
	}
}

// At the Mac, --remote asks for Touch ID once; over SSH it is refused, and
// --no-remote is not.
func TestRemoteMark(t *testing.T) {
	a, asked := remoteApp(t, overSSH, true, nil)
	errb := a.Stderr.(interface{ String() string })
	if code := a.Run([]string{"edit", "GH", "--remote"}); code == 0 || !strings.Contains(errb.String(), "can't be done from one") || asked.Len() > 0 {
		t.Fatalf("--remote over SSH: %d %s %s", code, errb, asked)
	}
	if _, k := remoteKey(t, "GH"); k.Remote != "" {
		t.Fatalf("changed over SSH: %+v", k)
	}
	if code := a.Run([]string{"edit", "GH", "--no-remote"}); code != 0 || asked.Len() > 0 {
		t.Fatalf("--no-remote over SSH: %d %s", code, errb)
	}
	if code := a.Run([]string{"edit", "GH", "--remote=default"}); code == 0 { // refuse -> alert is less strict too
		t.Fatalf("back to the setting over SSH: %s", errb)
	}
	a.came = &agent.Where{}
	if code := a.Run([]string{"edit", "GH", "--remote"}); code != 0 || !strings.Contains(asked.String(), "Let GH be used in SSH sessions without an alert?") {
		t.Fatalf("--remote at the Mac: %d %s %q", code, errb, asked)
	}
	if _, k := remoteKey(t, "GH"); k.Remote != store.RemoteAllow {
		t.Fatalf("not marked: %+v", k)
	}
	// Stricter needs no question.
	asked.Reset()
	if code := a.Run([]string{"edit", "GH", "--remote=default"}); code != 0 || asked.Len() > 0 {
		t.Fatalf("allow -> default: %d %s %q", code, errb, asked)
	}
	// A Touch ID key: --remote says why it changes nothing.
	if code := a.Run([]string{"edit", "PROD", "--remote"}); code == 0 || !strings.Contains(errb.String(), "asks for Touch ID") {
		t.Fatalf("touch-id key: %s", errb)
	}
}

func TestRemoteMarkTouchIDDeclined(t *testing.T) {
	a, _ := remoteApp(t, agent.Where{}, true, errors.New("cancelled"))
	if code := a.Run([]string{"edit", "GH", "--remote"}); code == 0 {
		t.Fatal("a declined Touch ID changed the mark")
	}
	if _, k := remoteKey(t, "GH"); k.Remote != "" {
		t.Fatalf("changed: %+v", k)
	}
	// Without Touch ID on this Mac, the person at the keyboard decides.
	b, asked := remoteApp(t, agent.Where{}, false, nil)
	if code := b.Run([]string{"edit", "GH", "--remote"}); code != 0 || asked.Len() > 0 {
		t.Fatalf("no Touch ID here: %d %q", code, asked)
	}
}

func TestRemoteSetting(t *testing.T) {
	a, asked := remoteApp(t, overSSH, true, nil)
	if code := a.Run([]string{"remote", "refuse"}); code != 0 || asked.Len() > 0 {
		t.Fatalf("refuse over SSH: %d", code)
	}
	if f, _ := remoteKey(t, "GH"); f.Settings.Remote != store.RemoteRefuse {
		t.Fatalf("not set: %+v", f.Settings)
	}
	if code := a.Run([]string{"remote", "alert"}); code == 0 {
		t.Fatal("loosened over SSH")
	}
	a.came = &agent.Where{}
	a.Agent, a.AgentName = true, "codex"
	if code := a.Run([]string{"remote", "alert"}); code == 0 || asked.Len() > 0 {
		t.Fatal("an agent loosened it")
	}
	a.Agent, a.AgentName = false, ""
	if code := a.Run([]string{"remote", "alert"}); code != 0 || asked.Len() == 0 {
		t.Fatalf("at the Mac: %d %q", code, asked)
	}
	if f, _ := remoteKey(t, "GH"); f.Settings.Remote != "" {
		t.Fatalf("not back: %+v", f.Settings)
	}
}

// The gate: refused keys are refused before they are read, with a log
// entry that says so, and an alert.
func TestRemoteGate(t *testing.T) {
	a, _ := remoteApp(t, overSSH, false, nil)
	if err := a.update(func(f *store.File) error { f.Get("NPM").Remote = store.RemoteRefuse; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := a.remoteGate("GH"); err != nil {
		t.Fatalf("a key without a mark: %v", err)
	}
	err := a.remoteGate("NPM")
	if err == nil || !strings.Contains(err.Error(), "ocluso edit NPM --remote") || !strings.Contains(err.Error(), "from 192.0.2.7") {
		t.Fatalf("NPM: %v", err)
	}
	if err := a.remoteGate("PROD"); err == nil || !strings.Contains(err.Error(), "Touch ID") {
		t.Fatalf("PROD: %v", err)
	}
	var denied []audit.Entry
	_ = audit.Each(func(e audit.Entry) {
		if e.Event == "denied" {
			denied = append(denied, e)
		}
	})
	if len(denied) != 2 || denied[0].Remote != "ssh from 192.0.2.7" || !strings.HasPrefix(denied[0].Result, "remote: ") {
		t.Fatalf("log: %+v", denied)
	}
	s, _ := alerts.Load(alertsFile())
	if s == nil || len(s.Items) != 2 || s.Items[0].Kind != "remote" || !s.Items[0].Refused || s.Items[0].Addr != "192.0.2.7" {
		t.Fatalf("alerts: %+v", s)
	}
	// At the Mac nothing is refused.
	a.came = &agent.Where{}
	if err := a.remoteGate("NPM"); err != nil {
		t.Fatal(err)
	}
}

// A key handed out over SSH: one alert a day, none for a key marked --remote.
func TestWatchRemote(t *testing.T) {
	a, _ := remoteApp(t, overSSH, false, nil)
	if err := a.update(func(f *store.File) error { f.Get("NPM").Remote = store.RemoteAllow; return nil }); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		a.audit(audit.Entry{Event: "access", Via: "shim", Tokens: []string{"GH", "NPM"}, Command: "gh pr list"})
	}
	s, _ := alerts.Load(alertsFile())
	var remote []alerts.Item
	for _, it := range s.Items {
		if it.Kind == "remote" {
			remote = append(remote, it)
		}
	}
	if len(remote) != 1 || remote[0].Tokens[0] != "GH" || remote[0].Count != 3 || remote[0].Remote != "ssh" {
		t.Fatalf("alerts: %+v", remote)
	}
	if l := remoteLine(remote[0]); l != "GH was used in an SSH session from 192.0.2.7, 3 times that day" {
		t.Fatalf("line: %q", l)
	}
	if h := remoteHelp(remote[0]); !strings.Contains(h, "ocluso edit GH --remote") || !strings.Contains(h, "--no-remote") {
		t.Fatalf("help: %q", h)
	}
}

func TestRemoteParts(t *testing.T) {
	for _, w := range []agent.Where{overSSH, {SSH: true, How: "tmux attached over ssh"}, {SSH: true, How: "the variables", Addr: "2001:db8::1"}} {
		how, addr := remoteParts(remoteText(w))
		if addr != w.Addr || how == "" {
			t.Errorf("%+v: %q %q", w, how, addr)
		}
	}
}
