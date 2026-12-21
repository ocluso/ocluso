package rules

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// TOML writes a [[rule]] the way ocluso writes it: every field it has, in a
// fixed order, quoted. Nothing written by someone else (comments, odd spacing)
// survives, so what is shown is what counts.
func (x *Rule) TOML(home string) string {
	var b strings.Builder
	b.WriteString("[[rule]]\n")
	if x.Off {
		b.WriteString("enabled = false\n")
	}
	list := func(name string, v []string) {
		if len(v) == 0 {
			return
		}
		q := make([]string, len(v))
		for i, s := range v {
			q[i] = strconv.Quote(s)
		}
		fmt.Fprintf(&b, "%s = [%s]\n", name, strings.Join(q, ", "))
	}
	one := func(name, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s = %s\n", name, strconv.Quote(v))
		}
	}
	list("keys", x.Keys)
	one("provider", x.Provider)
	var cs []string
	for _, c := range x.Classes {
		cs = append(cs, c.String())
	}
	list("class", cs)
	one("command", x.Command)
	one("action", x.Action)
	one("who", x.Who)
	folder := x.Folder
	if home != "" && folder != "" {
		if rel, err := filepath.Rel(home, folder); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			folder = "~/" + rel
		}
	}
	one("folder", folder)
	if x.When != nil {
		list("when", x.When.List)
	}
	if x.TZ != nil {
		one("tz", x.TZ.Name)
	}
	if x.Rate != nil {
		one("rate", x.Rate.Text)
	}
	one("decision", x.Do.String())
	one("then", x.Then)
	return b.String()
}

// Describe says a rule in a sentence, from its fields alone: "AI agents may not
// use GITHUB_TOKEN for admin actions at weekends."
func (x *Rule) Describe() string {
	var b strings.Builder
	if x.Off {
		b.WriteString("Off, so it holds for nothing: ")
	}
	need := "needs"
	switch x.Who {
	case "agents":
		b.WriteString("AI agents")
		need = "need"
	case "people":
		b.WriteString("People")
		need = "need"
	case "ssh":
		b.WriteString("Anyone over SSH")
	case "nobody":
		b.WriteString("Commands with nobody at the Mac")
		need = "need"
	case "":
		b.WriteString("Everyone, you included,")
	default:
		b.WriteString(agent.Label(x.Who))
	}
	verb := map[Kind]string{Allow: "may", Notify: "may, with an alert,", TouchID: need + " Touch ID (" + shortDur(x.Do.Window) + " at a time) to", TouchIDEach: need + " Touch ID every time to", Approve: need + " the company's approval to", Deny: "may not"}[x.Do.Kind]
	fmt.Fprintf(&b, " %s ", verb)
	switch x.Action {
	case "clone":
		b.WriteString("clone repositories")
	case "workflow":
		b.WriteString("run or enable workflows")
	case "read-secret":
		b.WriteString("read a key or a secret's value")
	default:
		b.WriteString("use")
	}
	with := " with"
	if x.Action == "" {
		with = ""
	}
	switch {
	case len(x.Keys) > 0:
		fmt.Fprintf(&b, "%s %s", with, strings.Join(x.Keys, ", "))
	case x.Provider != "":
		fmt.Fprintf(&b, "%s any %s key", with, x.Provider)
	case x.Action == "":
		b.WriteString(" any key")
	}
	if len(x.Classes) > 0 {
		var cs []string
		for _, c := range x.Classes {
			cs = append(cs, c.String())
		}
		fmt.Fprintf(&b, " for %s actions", strings.Join(cs, " or "))
	}
	if x.Command != "" {
		fmt.Fprintf(&b, " to run %q", x.Command)
	}
	if x.Folder != "" {
		fmt.Fprintf(&b, " in %s", x.Folder)
	}
	if x.When != nil {
		fmt.Fprintf(&b, " %s", whenWords(x.When.Text))
		if x.TZ != nil {
			fmt.Fprintf(&b, " (%s time)", x.TZ.Name)
		}
	}
	if x.Rate != nil {
		fmt.Fprintf(&b, " once they pass %s", x.Rate.Text)
	}
	if x.Then == "pause" {
		b.WriteString(", and their conversation is paused")
	}
	return strings.TrimSpace(b.String()) + "."
}

// Span is where a [[rule]] at the top is in a file: lines Start to End,
// counted from 0, End not included.
type Span struct{ Index, Start, End int }

// RuleSpans finds the [[rule]] tables at the top of a rules file, numbered as
// Parse numbers them.
func RuleSpans(src string) []Span {
	lines := strings.Split(src, "\n")
	var out []Span
	open := -1
	for i, raw := range lines {
		l := strings.TrimSpace(stripComment(raw))
		if !strings.HasPrefix(l, "[") {
			continue
		}
		if open >= 0 {
			out[len(out)-1].End = i
			open = -1
		}
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "[["), "]]"))
		if strings.HasPrefix(l, "[[") && inner == "rule" {
			out = append(out, Span{Index: len(out) + 1, Start: i, End: len(lines)})
			open = i
		}
	}
	return out
}
