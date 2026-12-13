package cli

import (
	"strings"
	"testing"
)

func TestSavedNames(t *testing.T) {
	var cmds []savedCmd
	for _, l := range []int{3, 4, 5, 9, 11, 13, 15} {
		cmds = append(cmds, savedCmd{Line: l, Keys: []string{"A"}})
	}
	cmds = append(cmds, savedCmd{Line: 20, Keys: []string{"B"}}, savedCmd{Line: 20, Keys: []string{"B"}})
	if got := strings.Join(savedNames(cmds), "; "); got != "A (lines 3-5, 9, 11, 13, …); B (line 20)" {
		t.Fatal(got)
	}
}
