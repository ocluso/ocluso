package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
)

// Guard is one piece of what keeps agents from reading keys, as it stands in
// its file now. Tools says whether a part is there; a Guard also changes when
// it is there but different: a hook that starts another program, or answers
// for fewer tools. ocluso compares them over time and tells the user when one
// goes or changes, unless ocluso itself changed it.
type Guard struct {
	ID   string // the same from one run to the next
	What string // "Claude Code's guard hook"
	File string
	// Print stands for ocluso's part of the file: a hash of it, "" when it
	// isn't there.
	Print string
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}

// hookPrint stands for the entries that run `ocluso hook NAME`, with their
// matcher and whatever else they hold. "" when there are none, or when the
// file switches all hooks off.
func hookPrint(path, event, name string) string {
	d := readJdoc(path)
	if d == nil {
		return ""
	}
	if off := d.at("disableAllHooks"); off != nil && off.kind == 't' {
		return ""
	}
	es, _ := d.elements("hooks", event)
	var mine []string
	for _, e := range es {
		if j := string(MarshalJSON(e, "")); strings.Contains(j, " hook "+name) {
			mine = append(mine, j)
		}
	}
	if len(mine) == 0 {
		return ""
	}
	return hashOf(strings.Join(mine, "\n"))
}

// Guards lists the guards of the shell and of the agents whose hooks can
// refuse a command: Claude Code, Codex and Cursor. The shims are the CLI's,
// as only it knows which commands have one.
func Guards(o Options) []Guard {
	H := func(p ...string) string { return filepath.Join(append([]string{o.Home}, p...)...) }
	var out []Guard
	for _, t := range o.targets("shell") {
		c, ok, _ := readFile(t.path)
		g := Guard{File: t.path}
		switch t.kind {
		case "owned":
			g.ID, g.What = "shell-script:"+t.path, "The script that blocks reading keys in agents' terminals"
			if strings.HasSuffix(t.path, ".fish") {
				g.What = "The ocluso file in fish's settings"
			}
			if ok {
				g.Print = hashOf(c)
			}
		case "block-sh":
			g.ID, g.What = "shell-lines:"+t.path, "The ocluso block in your shell file"
			if s, e := findBlock(c, shMarkers); ok && s >= 0 && e > s {
				g.Print = hashOf(c[s:e])
			}
		default:
			continue
		}
		out = append(out, g)
	}
	settings := H(".claude", "settings.json")
	return append(out,
		Guard{"claude-guard", "Claude Code's guard hook", settings, hookPrint(settings, "PreToolUse", "claude-pre-tool-use")},
		Guard{"claude-start", "Claude Code's start hook, which puts the shims first", settings, hookPrint(settings, "SessionStart", "claude-session-start")},
		Guard{"codex-guard", "Codex's guard hook", H(".codex", "hooks.json"), hookPrint(H(".codex", "hooks.json"), "PreToolUse", "codex-pre-tool-use")},
		Guard{"cursor-guard", "Cursor's guard hook", H(".cursor", "hooks.json"), hookPrint(H(".cursor", "hooks.json"), "beforeShellExecution", "cursor-before-shell")},
	)
}
