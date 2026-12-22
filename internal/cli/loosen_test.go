package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// Whoever runs the unit tests, they are a person's, in a terminal.
func init() {
	lookWho = func() agent.Behind { return agent.Behind{By: agent.ByTerminal, Name: "tests"} }
}

func TestLoosenByWho(t *testing.T) {
	asked := 0
	was := touchHereFn
	defer func() { touchHereFn = was }()
	for _, c := range []struct {
		who     agent.Behind
		touch   error // touchHere's answer: nil, this Mac can ask
		ssh     bool
		ok, ask bool
	}{
		{agent.Behind{By: agent.ByApp, Name: "Terminal"}, nil, false, true, false},
		{agent.Behind{By: agent.ByApp, Name: "Ocluso"}, nil, false, true, false},
		{agent.Behind{By: agent.BySSH, Name: "sshd-session"}, nil, false, true, false},
		{agent.Behind{By: agent.ByAgent, Name: "claude-code"}, nil, false, false, false},
		{agent.Behind{By: agent.ByNobody}, errors.New("no Mac"), false, false, false},
		{agent.Behind{By: agent.ByNobody}, nil, false, true, true},
		{agent.Behind{By: agent.ByMux, Name: "tmux"}, nil, false, true, true},
		{agent.Behind{By: agent.ByMux, Name: "tmux"}, nil, true, true, false}, // in an SSH session: as before
		{agent.Behind{By: agent.ByNobody}, nil, true, true, true},             // the variables alone don't make a session
	} {
		a, _, _ := testApp(t)
		if c.ssh {
			t.Setenv("SSH_CONNECTION", "10.0.0.1 1 10.0.0.2 22")
		} else {
			t.Setenv("SSH_CONNECTION", "")
		}
		b := c.who
		a.behind = &b
		asked = 0
		touchHereFn = func() error { return c.touch }
		askWhoFn = func(a *App, what, why string) error { asked++; return nil }
		err := a.loosen("deleting a token")
		if (err == nil) != c.ok || (asked == 1) != c.ask {
			t.Errorf("%+v (ssh %v): err %v, asked %d", c.who, c.ssh, err, asked)
		}
		// Once is enough: the same command doesn't ask again.
		if err == nil && (a.loosen("lowering a key's level") != nil || asked > 1) {
			t.Errorf("%+v: asked again", c.who)
		}
		if err == nil && c.ask && !a.alreadyAsked() {
			t.Errorf("%+v: a later question would be asked again", c.who)
		}
	}
	askWhoFn = askPerson
}

func TestLoosenRefusalIsTold(t *testing.T) {
	a, _, _ := testApp(t)
	a.behind = &agent.Behind{By: agent.ByMux, Name: "screen"}
	was := touchHereFn
	defer func() { touchHereFn = was }()
	touchHereFn = func() error { return errors.New("not a Mac") }
	err := a.loosen("deleting a token")
	if err == nil || !strings.Contains(err.Error(), "screen, which any program can type into") {
		t.Fatalf("refusal: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(os.Getenv("OCLUSO_HOME"), "alerts.json"))
	if !strings.Contains(string(b), "can't trace to you tried deleting a token") {
		t.Errorf("no alert: %s", b)
	}
}

func TestEditLoosens(t *testing.T) {
	specs := append(append(append([]spec{{"level", "", kString}}, touchSpecs...), metaSpecs...), scopeSpecs...)
	for in, want := range map[string]bool{
		"K --note hi": false, "K --no-agents": false, "K --stand-in": false, "K --touch-id": false, "K --locked-agents": false,
		"K --agents": true, "K --agents=codex": true, "K --no-stand-in": true, "K --for curl": true, "K --only /tmp": true,
		"K --check-url https://x": true, "K --no-touch-id": true, "K --every 12h": true,
	} {
		p, err := parse(strings.Fields(in), specs, false)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if editLoosens(p) != want {
			t.Errorf("%s: %v", in, !want)
		}
	}
}
