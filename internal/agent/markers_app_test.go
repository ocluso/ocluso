package agent

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// The app runs the CLI for a person, also when an AI tool opened it: it must
// drop every marker the CLI reads, or the person is refused as an agent.
func TestAppDropsEveryMarker(t *testing.T) {
	b, err := os.ReadFile("../../gui/Sources/CLI.swift")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)static let agentMarkers = \[(.*?)\]`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no agentMarkers in CLI.swift")
	}
	var app []string
	for _, x := range regexp.MustCompile(`"([A-Z_]+)"`).FindAllSubmatch(m[1], -1) {
		app = append(app, string(x[1]))
	}
	for _, env := range AllMarkers() {
		if !slices.Contains(app, env) {
			t.Errorf("the app doesn't drop %s", env)
		}
	}
}
