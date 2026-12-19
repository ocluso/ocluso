package cli

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// notifyApp is a person's ocluso with a log, and Touch ID as the test says.
func notifyApp(t *testing.T, touch bool, answer error) (*App, *strings.Builder) {
	t.Helper()
	a, _, _ := testApp(t)
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	asked := &strings.Builder{}
	canAsk, confirm := notifyCanAsk, notifyConfirm
	notifyCanAsk = func() bool { return touch }
	notifyConfirm = func(_ *App, title, _ string) error { asked.WriteString(title + "\n"); return answer }
	t.Cleanup(func() { notifyCanAsk, notifyConfirm = canAsk, confirm })
	return a, asked
}

func switches(t *testing.T) store.Notify {
	t.Helper()
	f, err := store.Load(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	return f.Settings.Notify
}

func notifyLog(t *testing.T) (out []audit.Entry) {
	t.Helper()
	_ = audit.Each(func(e audit.Entry) {
		if strings.HasPrefix(e.Result, "notify ") || e.Event == "denied" {
			out = append(out, e)
		}
	})
	return out
}

// Agents can't switch the app's alerts off, or on: it is refused and logged.
func TestNotifyAgentRefused(t *testing.T) {
	a, asked := notifyApp(t, true, nil)
	a.Agent, a.AgentName = true, "claude-code"
	for _, args := range [][]string{{"notify", "alerts", "off"}, {"notify", "plain", "on"}, {"notify", "--from-app", "alerts=off"}} {
		errb := a.Stderr.(interface{ String() string })
		if code := a.Run(args); code == 0 || !strings.Contains(errb.String(), "not available to AI agents") {
			t.Fatalf("%v: an agent changed a switch: %d %s", args, code, errb)
		}
	}
	if n := switches(t); n != (store.Notify{}) {
		t.Fatalf("an agent changed the switches: %+v", n)
	}
	if asked.Len() > 0 {
		t.Fatalf("an agent's request reached Touch ID: %s", asked)
	}
	if l := notifyLog(t); len(l) != 3 || l[0].Event != "denied" {
		t.Fatalf("refusals not logged: %+v", l)
	}
	// Reading them is fine.
	if code := a.Run([]string{"notify", "--json"}); code != 0 {
		t.Fatalf("an agent could not read the switches")
	}
}

// Turning a switch off asks for Touch ID where the Mac has it, and logs the old and new value.
func TestNotifyOffNeedsTouchIDAndIsLogged(t *testing.T) {
	a, asked := notifyApp(t, true, errors.New("the Touch ID prompt was declined"))
	if code := a.Run([]string{"notify", "alerts", "off"}); code == 0 {
		t.Fatalf("alerts went off although Touch ID was declined")
	}
	if switches(t).AlertsOff || !strings.Contains(asked.String(), "Turn off Alerts?") {
		t.Fatalf("declined, yet: %+v (asked %q)", switches(t), asked)
	}
	notifyConfirm = func(*App, string, string) error { return nil }
	if code := a.Run([]string{"notify", "alerts", "off"}); code != 0 {
		t.Fatalf("approved, still refused: %s", a.Stderr)
	}
	if !switches(t).AlertsOff {
		t.Fatalf("alerts still on")
	}
	notifyConfirm = func(*App, string, string) error { t.Fatal("turning on asked for Touch ID"); return nil }
	if code := a.Run([]string{"notify", "downloads", "on"}); code != 0 || !switches(t).Downloads {
		t.Fatalf("downloads on: %s", a.Stderr)
	}
	l := notifyLog(t)
	if len(l) != 2 || l[0].Result != "notify alerts on -> off (Touch ID)" || l[1].Result != "notify downloads off -> on" || l[0].Event != "edit" || l[0].Actor != "human" {
		t.Fatalf("log: %+v", l)
	}

	// The app shows when and by what.
	out := a.Stdout.(interface {
		String() string
		Reset()
	})
	out.Reset()
	if code := a.Run([]string{"notify", "--json"}); code != 0 {
		t.Fatal(a.Stderr)
	}
	var r struct{ Switches []switchState }
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatal(err, out.String())
	}
	alerts := r.Switches[0]
	if alerts.ID != "alerts" || alerts.On || !alerts.Warn || alerts.OffAt == nil || alerts.Unrecorded || !strings.Contains(alerts.OffBy, "Touch ID") {
		t.Fatalf("alerts: %+v", alerts)
	}
	if r.Switches[1].Warn || r.Switches[2].Warn || !r.Switches[2].On {
		t.Fatalf("others: %+v", r.Switches)
	}
}

// Without Touch ID on this Mac, the person at the command line decides.
// A switch that went off outside ocluso shows as such.
func TestNotifyNoTouchIDAndUnrecorded(t *testing.T) {
	a, _ := notifyApp(t, false, errors.New("must not be asked"))
	if code := a.Run([]string{"notify", "plain", "off"}); code != 0 || !switches(t).PlainOff {
		t.Fatalf("no Touch ID here: %s", a.Stderr)
	}
	// Something wrote the file itself.
	if err := store.Update(config.TokensFile(), func(f *store.File) error { f.Settings.Notify.ProjectsOff = true; return nil }); err != nil {
		t.Fatal(err)
	}
	out := a.Stdout.(interface {
		String() string
		Reset()
	})
	out.Reset()
	a.Run([]string{"notify", "--json"})
	var r struct{ Switches []switchState }
	_ = json.Unmarshal([]byte(out.String()), &r)
	if p := r.Switches[1]; !p.Warn || p.Unrecorded || strings.Contains(p.OffBy, "Touch ID") {
		t.Fatalf("plain: %+v", p)
	}
	if p := r.Switches[3]; !p.Warn || !p.Unrecorded {
		t.Fatalf("projects went off outside ocluso: %+v", p)
	}
}

// The app's old preferences are carried over once. What they had off stays
// off only with Touch ID: any program could have written them.
func TestNotifyFromApp(t *testing.T) {
	a, asked := notifyApp(t, true, nil)
	if code := a.Run([]string{"notify", "--from-app", "alerts=off,plain=on,downloads=on,projects=on"}); code != 0 {
		t.Fatal(a.Stderr)
	}
	if n := switches(t); !n.AlertsOff || n.PlainOff || !n.Downloads || n.ProjectsOff || !n.FromApp {
		t.Fatalf("carried over: %+v", n)
	}
	if !strings.Contains(asked.String(), "Keep Alerts off") {
		t.Fatalf("asked: %q", asked)
	}
	l := notifyLog(t)
	if len(l) != 2 || !strings.HasPrefix(l[0].Result, "notify alerts on -> off (from the app's old preferences)") || l[1].Result != "notify downloads off -> on (from the app's old preferences)" {
		t.Fatalf("log: %+v", l)
	}
	// Once only.
	if code := a.Run([]string{"notify", "--from-app", "alerts=on,downloads=off"}); code != 0 {
		t.Fatal(a.Stderr)
	}
	if n := switches(t); !n.AlertsOff || !n.Downloads {
		t.Fatalf("carried over twice: %+v", n)
	}

	// Declined: what the app had off is on again, and it is not asked again.
	a, asked = notifyApp(t, true, errors.New("the Touch ID prompt was declined"))
	if code := a.Run([]string{"notify", "--from-app", "alerts=off,plain=off,projects=on"}); code != 0 {
		t.Fatal(a.Stderr)
	}
	if n := switches(t); n.AlertsOff || n.PlainOff || !n.FromApp || !strings.Contains(asked.String(), "Keep Alerts and Plain-text alerts off") {
		t.Fatalf("declined: %+v %q", n, asked)
	}

	// Switches ocluso already has win over the app's preferences.
	a, _ = notifyApp(t, false, nil)
	a.Run([]string{"notify", "projects", "off"})
	if code := a.Run([]string{"notify", "--from-app", "alerts=off,projects=on"}); code != 0 {
		t.Fatal(a.Stderr)
	}
	if n := switches(t); n.AlertsOff || !n.ProjectsOff || !n.FromApp {
		t.Fatalf("the app's preferences overrode ocluso's: %+v", n)
	}
}
