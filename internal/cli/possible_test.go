package cli

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
)

// A possible key warns and lets the commit through; a sure one stops it.
func TestCommitOutcome(t *testing.T) {
	sure := commitcheck.Hit{File: "a.sh", Line: 2, Kind: "GitHub token"}
	maybe := commitcheck.Hit{File: "b.sh", Line: 5, Kind: "PGPASSWORD", Possible: commitcheck.InCommand}
	finder := commitcheck.NewFinder(nil)

	a, out, errb := testApp(t)
	err := a.commitOutcome(commitcheck.Scan{Hits: []commitcheck.Hit{maybe}}, nil, nil, finder, false, true)
	if err != nil || !strings.Contains(errb.String(), "b.sh:5  PGPASSWORD (password in a command)") || !strings.Contains(errb.String(), "does not stop the commit") ||
		!strings.Contains(errb.String(), commitcheck.AllowMark) || out.Len() > 0 {
		t.Fatalf("possible: %v\n%s%s", err, out, errb)
	}

	a, out, errb = testApp(t)
	err = a.commitOutcome(commitcheck.Scan{Hits: []commitcheck.Hit{sure, maybe}}, nil, nil, finder, false, true)
	var ee exitError
	if !errors.As(err, &ee) || ee.code != exitErr || !strings.Contains(errb.String(), "stopped") || !strings.Contains(errb.String(), "a.sh:2  GitHub token") ||
		!strings.Contains(errb.String(), "b.sh:5  PGPASSWORD (password in a command)") {
		t.Fatalf("sure: %v\n%s%s", err, out, errb)
	}

	// JSON: "hits" and "ok" are about sure keys, as before.
	for _, c := range []struct {
		hits []commitcheck.Hit
		ok   bool
	}{{[]commitcheck.Hit{maybe}, true}, {[]commitcheck.Hit{sure, maybe}, false}} {
		a, out, _ = testApp(t)
		err = a.commitOutcome(commitcheck.Scan{Hits: c.hits}, nil, nil, finder, true, true)
		var res struct {
			OK       bool
			Hits     []commitcheck.Hit
			Possible []commitcheck.Hit
		}
		if json.Unmarshal(out.Bytes(), &res) != nil || res.OK != c.ok || len(res.Hits) != len(c.hits)-1 || len(res.Possible) != 1 || res.Possible[0].Possible != commitcheck.InCommand || (err == nil) != c.ok {
			t.Errorf("json: %v %s", err, out)
		}
	}
}

// A possible key that is sure elsewhere, or a stored key's value, counts.
func TestReportSettle(t *testing.T) {
	places := reportPlaces{}
	for i, id := range []string{"shell_files", "env_files"} {
		places[id] = &reportPlace{ID: id, Items: []reportItem{}, all: map[string]bool{}, order: i}
	}
	sh, env := places["shell_files"], places["env_files"]
	sh.addKeys("~/.zshrc", []string{"GITHUB_TOKEN", "INTERNAL_KEY"}, []string{"v-sure", "v-maybe"}, []string{"", commitcheck.ByName})
	env.addKeys("app/.env", []string{"A_KEY", "B_KEY", "C_KEY", "D_KEY"}, []string{"v-sure", "v-stored", "v-maybe", "v-url"},
		[]string{commitcheck.ByName, commitcheck.ByName, commitcheck.ByName, commitcheck.InAddress})
	places.settle(func(v string) bool { return v == "v-stored" })

	if sh.Keys != 1 || env.Keys != 2 || len(env.Items) != 1 || strings.Join(env.Items[0].Names, ",") != "A_KEY,B_KEY" || env.Items[0].Keys != 2 {
		t.Fatalf("sure: %+v %+v", sh, env)
	}
	possible, n := places.possible()
	if n != 2 || len(possible) != 3 {
		t.Fatalf("possible: %d %+v", n, possible)
	}
	if p := possible[1]; p.Place != "env_files" || p.Where != "app/.env" || strings.Join(p.Names, ",") != "C_KEY" || p.Why != commitcheck.ByName {
		t.Errorf("%+v", p)
	}
	if p := possible[2]; strings.Join(p.Names, ",") != "D_KEY" || p.Why != commitcheck.InAddress {
		t.Errorf("%+v", p)
	}
	b, _ := json.Marshal(possible[0])
	if string(b) != `{"place":"shell_files","where":"~/.zshrc","names":["INTERNAL_KEY"],"keys":1,"why":"random, no known format"}` {
		t.Errorf("%s", b)
	}
}

func TestSplitSaved(t *testing.T) {
	cmds := []savedCmd{{Line: 3, Keys: []string{"GitHub token", "PGPASSWORD"}, values: []string{"a", "b"}, possible: []string{"", commitcheck.InCommand}, labels: []string{"GitHub token", "PGPASSWORD"}}}
	sure, maybe := splitSaved(cmds)
	if len(sure) != 1 || len(maybe) != 1 || strings.Join(savedNames(sure), ";") != "GitHub token (line 3)" || strings.Join(savedNames(maybe), ";") != "PGPASSWORD (line 3)" || maybe[0].values[0] != "b" {
		t.Fatalf("%+v %+v", sure, maybe)
	}
}
