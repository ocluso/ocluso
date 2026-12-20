package broker

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// helper plays ocluso's Touch ID helper: it connects to the broker itself,
// asks for the words to show, and answers approve. It records the words.
func helper(socket string, approve bool, words *string) func(id string) error {
	return func(id string) error {
		c, err := net.Dial("unix", socket)
		if err != nil {
			return err
		}
		defer c.Close()
		enc, dec := json.NewEncoder(c), json.NewDecoder(c)
		enc.Encode(Request{V: ProtocolVersion, Op: "presence", ID: id})
		var r Reply
		if err := dec.Decode(&r); err != nil {
			return err
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
		*words = r.Reason
		enc.Encode(Request{V: ProtocolVersion, Op: "presence", ID: id, OK: approve})
		return dec.Decode(&r)
	}
}

func acceptHelper(d *Daemon) {
	d.Presence = func(*net.UnixConn, int) error { return nil }
	d.askWait = 2 * time.Second
}

var presenceTokens = map[string]TokenPolicy{
	"PROD": {Hosts: []string{"api.github.com"}, AgentAllowed: true, RequirePresence: true},
	"EASY": {Hosts: []string{"api.github.com"}, AgentAllowed: true},
}
var presenceValues = map[string]string{"PROD": "ghp_prodvalue0123456789", "EASY": "ghp_easyvalue0123456789"}

func TestTouchIDBeforeAKeyThatNeedsIt(t *testing.T) {
	path, events := startTest(t, presenceTokens, presenceValues, acceptHelper)
	var words string
	src := Source{Name: "broker", Socket: path}
	if rep, err := src.Status(); err != nil || !rep.TouchID || rep.NoTouchID != "" {
		t.Errorf("status doesn't say it can ask: %+v %v", rep, err)
	}
	src.Ask = helper(path, true, &words)
	rep, c, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"})
	if err != nil || rep.BaseURL == "" {
		t.Fatalf("approved: %+v %v", rep, err)
	}
	c.Close()
	// The words come from the broker, and name the key, the host and the program.
	if !strings.Contains(words, "PROD") || !strings.Contains(words, "api.github.com") || !strings.Contains(words, "process ") {
		t.Errorf("the helper was shown %q", words)
	}
	found := false
	for _, e := range events() {
		if e.Event == "access" && e.Result == "approved with Touch ID" {
			found = true
		}
	}
	if !found {
		t.Errorf("the log doesn't say Touch ID was given: %+v", events())
	}

	// A key that doesn't need it is not asked about.
	asked := false
	src.Ask = func(string) error { asked = true; return nil }
	if _, c, err := src.Open(Request{Op: "http", Token: "EASY", Host: "api.github.com"}); err != nil || asked {
		t.Fatalf("EASY: asked=%v %v", asked, err)
	} else {
		c.Close()
	}
}

func TestNoTouchIDNoKey(t *testing.T) {
	path, events := startTest(t, presenceTokens, presenceValues, acceptHelper)
	var words string
	src := Source{Name: "broker", Socket: path, Ask: helper(path, false, &words)}
	if _, _, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "not approved") {
		t.Fatalf("declined: %v", err)
	}
	// Nobody answers: the request ends when the person's time is up.
	src.Ask = func(string) error { return nil }
	if _, _, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "none came within") {
		t.Fatalf("no answer: %v", err)
	}
	// A caller that can't bring a person is refused at once.
	src.Ask = nil
	if _, _, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "can't bring one") {
		t.Fatalf("no Ask: %v", err)
	}
	for _, e := range events() {
		if e.Event == "access" {
			t.Errorf("a key went out without Touch ID: %+v", e)
		}
	}
}

// Only ocluso's own helper may answer for a person, and only once.
func TestOnlyTheHelperAnswersOnce(t *testing.T) {
	path, events := startTest(t, presenceTokens, presenceValues, func(d *Daemon) {
		d.Presence = func(*net.UnixConn, int) error { return errors.New("not signed by ocluso's team") }
		d.askWait = 500 * time.Millisecond
	})
	var words string
	src := Source{Name: "broker", Socket: path, Ask: helper(path, true, &words)}
	if _, _, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || err.Error() != "not allowed" {
		t.Fatalf("an impostor's yes: %v", err)
	}
	if words != "" {
		t.Errorf("an impostor was shown %q", words)
	}
	denied := false
	for _, e := range events() {
		if e.Event == "denied" && e.Command == "presence" && strings.Contains(e.Result, "not ocluso's Touch ID helper") {
			denied = true
		}
	}
	if !denied {
		t.Errorf("the impostor is not in the log: %+v", events())
	}

	path2, _ := startTest(t, presenceTokens, presenceValues, acceptHelper)
	twice := Source{Name: "broker", Socket: path2}
	twice.Ask = func(id string) error {
		if err := helper(path2, true, &words)(id); err != nil {
			return err
		}
		if err := helper(path2, true, &words)(id); err == nil || !strings.Contains(err.Error(), "no request is waiting") {
			t.Errorf("a second answer for the same request: %v", err)
		}
		return nil
	}
	if _, c, err := twice.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
}

func TestNoWayToAsk(t *testing.T) {
	path, _ := startTest(t, presenceTokens, presenceValues, func(d *Daemon) { d.NoPresence = "this ocluso is not signed" })
	var words string
	src := Source{Name: "broker", Socket: path, Ask: helper(path, true, &words)}
	if rep, err := src.Status(); err != nil || rep.TouchID || rep.NoTouchID != "this ocluso is not signed" {
		t.Errorf("status: %+v %v", rep, err)
	}
	if _, _, err := src.Open(Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "this ocluso is not signed") {
		t.Fatalf("got %v", err)
	}
}

// A broker that runs as another user can't tell a person from an agent: a key
// for people only takes Touch ID there, or is refused with the reason.
func TestPeopleOnlyKeyAtABlindBroker(t *testing.T) {
	if name, _ := agent.Of(os.Getpid()); name != "" {
		t.Skip("the test runs inside " + name + ", so the broker sees an agent, not an unknown caller")
	}
	tokens := map[string]TokenPolicy{"ADMIN": {Hosts: []string{"api.github.com"}}}
	values := map[string]string{"ADMIN": "ghp_adminvalue0123456789"}
	blind := func(d *Daemon) { d.blind = true }

	path, _ := startTest(t, tokens, values, blind, acceptHelper)
	var words string
	src := Source{Name: "broker", Socket: path, Ask: helper(path, true, &words)}
	if _, c, err := src.Open(Request{Op: "http", Token: "ADMIN", Host: "api.github.com"}); err != nil {
		t.Fatalf("with Touch ID: %v", err)
	} else {
		c.Close()
	}

	path, _ = startTest(t, tokens, values, blind, func(d *Daemon) { d.NoPresence = "not signed" })
	src = Source{Name: "broker", Socket: path, Ask: helper(path, true, &words)}
	if _, _, err := src.Open(Request{Op: "http", Token: "ADMIN", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "for people only") || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("without a way to ask: %v", err)
	}
}
