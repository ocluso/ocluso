package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/store"
)

// rotateAuto turns away exactly the providers rotatesItself says can't.
func TestRotatesItselfMatchesRotateAuto(t *testing.T) {
	a, _, _ := testApp(t)
	p, _ := parse(nil, nil, false)
	for _, name := range checks.Providers {
		err := a.rotateAuto(&store.File{}, &store.Token{Name: "K", Provider: name}, p)
		refused := err != nil && strings.Contains(err.Error(), "can rotate themselves")
		if ok, _ := rotatesItself(name); ok == refused {
			t.Errorf("%s: rotatesItself says %v, rotateAuto says %v", name, ok, err)
		}
	}
}

// The README shows what `ocluso providers` prints, and the JSON keeps what
// the app reads.
func TestProvidersOutput(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range providerTable()[1:] {
		md := "| `" + row[0] + "` | " + strings.Join(row[1:], " | ") + " |"
		if !strings.Contains(string(readme), md+"\n") {
			t.Errorf("README.md lacks the line\n%s", md)
		}
	}
	a, out, _ := testApp(t)
	if code := a.Run([]string{"providers", "--json"}); code != 0 {
		t.Fatal(code)
	}
	var got struct {
		Providers []map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got.Providers) != len(checks.Providers) {
		t.Fatalf("%v %s", err, out)
	}
	for _, p := range got.Providers {
		for _, k := range append([]string{"name", "label"}, capNames...) {
			if _, ok := p[k]; !ok {
				t.Errorf("%v: no %s", p["name"], k)
			}
		}
	}
}
