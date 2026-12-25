package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Which tools ocluso is connected to, part by part. Stricter than Status,
// which only looks for ocluso's name in each file: here a part counts only if
// it is really there and the program it starts exists.

// Part is one thing ocluso adds to a tool.
type Part struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

// Tool is a program ocluso can be connected to.
type Tool struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`    // connected | partial | missing | not_installed
	Automatic bool   `json:"automatic"` // `ocluso setup` does it
	Parts     []Part `json:"parts"`
	Fix       string `json:"fix"` // a command
	Note      string `json:"note,omitempty"`
}

const (
	partCommands     = "commands"
	partGuard        = "guard"
	partInstructions = "instructions"
	partMCP          = "MCP server"
)

// LeftOutNote is what the shell says of itself when the user left it out.
const LeftOutNote = "left as it is, as you chose. There, start what needs a key with `ocluso run -- COMMAND`"

// NoShellNote is what an AI tool that gets ocluso's commands from the shell
// file says while the shell is left out.
const NoShellNote = "your terminal is left out, so a command it runs gets its key through `ocluso run -- COMMAND` or ocluso's own tool, not by itself"

// UsesShell reports whether an AI tool gets ocluso's commands (its shims
// first on PATH) from the user's shell file. Claude Code puts them first
// itself at the start of a session, and Claude Desktop runs no commands.
func UsesShell(id string) bool { return id != "shell" && id != "claude" && id != "claude-desktop" }

func partOK(ps []Part, name string) bool {
	for _, p := range ps {
		if p.Name == name {
			return p.OK
		}
	}
	return false
}

func runnable(bin string) bool {
	_, err := exec.LookPath(bin) // a path is checked as it is
	return bin != "" && err == nil
}

// hooked reports whether one of the entries runs `ocluso hook NAME` with an
// ocluso that exists.
func hooked(entries []any, name string) bool {
	var cmds []string
	for _, e := range entries {
		cmds = append(cmds, strField(e, "command"))
		if o, ok := e.(*Obj); ok {
			hs, _ := o.M["hooks"].([]any)
			for _, h := range hs {
				cmds = append(cmds, strField(h, "command"))
			}
		}
	}
	for _, c := range cmds {
		bin, ok := strings.CutSuffix(c, " hook "+name)
		if len(bin) > 1 && bin[0] == '\'' {
			bin = strings.ReplaceAll(bin[1:len(bin)-1], `'\''`, "'")
		}
		if ok && filepath.Base(bin) == "ocluso" && runnable(bin) {
			return true
		}
	}
	return false
}

func hasBlock(path string, m markers) bool {
	c, ok, _ := readFile(path)
	s, _ := findBlock(c, m)
	return ok && s >= 0
}

func readJdoc(path string) *jdoc {
	src, err := readMCP(MCPConfig{Path: path})
	if err != nil {
		return nil
	}
	if src, err = relaxJSON(src); err != nil {
		return nil
	}
	d, err := newJdoc(src)
	if err != nil {
		return nil
	}
	return d
}

// IsOclusoMCP reports whether e is ocluso's own MCP server, switched on and
// with nothing else in it.
func IsOclusoMCP(e MCPEntry) bool {
	return e.Bin != "" && len(e.Args) == 1 && e.Args[0] == "mcp" && !e.Off && runnable(e.Bin) && len(e.Keys) == 0 && len(e.Doubts) == 0
}

// serves reports whether one of the app's own settings files lists ocluso's
// MCP server for every folder.
func serves(home, app string) bool {
	for _, c := range MCPConfigs(home) {
		if c.App != app {
			continue
		}
		es, _ := ListMCP(c)
		for _, e := range es {
			if e.For == "" && IsOclusoMCP(e) {
				return true
			}
		}
	}
	return false
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func listed(d *jdoc, name string, path ...string) (found, any bool) {
	vals, arr := d.elements(path...)
	for _, v := range vals {
		found = found || v == name
	}
	return found, arr != nil
}

func gemini(o Options, shell bool) []Part {
	p := filepath.Join(o.Home, ".gemini", "settings.json")
	guard, mcp, read := false, serves(o.Home, "Gemini CLI"), true
	if d := readJdoc(p); d != nil {
		es, _ := d.elements("hooks", "BeforeTool")
		guard = hooked(es, "gemini-before-tool")
		if on := d.at("hooksConfig", "enabled"); on != nil && on.kind == 'f' {
			guard = false
		}
		if off, _ := listed(d, "ocluso-guard", "hooksConfig", "disabled"); off {
			guard = false
		}
		if off, _ := listed(d, "ocluso", "mcp", "excluded"); off {
			mcp = false
		}
		if ok, limited := listed(d, "ocluso", "mcp", "allowed"); limited && !ok {
			mcp = false
		}
		if n := d.at("context", "fileName"); n != nil { // it may have been told to read other files instead
			read = strings.Contains(d.src[n.start:n.end], `"GEMINI.md"`)
		}
	}
	return []Part{{partCommands, shell}, {partGuard, guard}, {partInstructions, read && hasBlock(filepath.Join(o.Home, ".gemini", "GEMINI.md"), mdMarkers)}, {partMCP, mcp}}
}

// each reports whether every file of the tool that lists servers has ocluso's.
func (o Options) each(id string) bool {
	ok, n := true, 0
	for _, t := range o.targets(id) {
		if !strings.HasPrefix(t.kind, "json-mcp") && t.kind != "yaml-goose" {
			continue
		}
		n++
		here := false
		c := MCPConfig{Path: t.path}
		for _, k := range MCPConfigs(o.Home) { // which app it belongs to tells where it lists servers
			if k.Path == t.path {
				c = k
			}
		}
		es, _ := ListMCP(c)
		for _, e := range es {
			here = here || e.For == "" && IsOclusoMCP(e)
		}
		ok = ok && here
	}
	return ok && n > 0
}

// windsurf: the guard exists only since Devin, whose hooks are documented.
func windsurf(o Options, shell bool) []Part {
	ps := []Part{{partCommands, shell}}
	for _, t := range o.targets("windsurf") {
		switch t.kind {
		case "json-devin-hooks":
			ok := false
			if d := readJdoc(t.path); d != nil {
				es, _ := d.elements("hooks", "PreToolUse")
				ok = hooked(es, "devin-pre-tool-use")
			}
			ps = append(ps, Part{partGuard, ok})
		case "block-md":
			if ch, err := o.plan([]target{t}); err == nil && len(ch) == 0 && !hasBlock(t.path, mdMarkers) {
				continue // no room for them
			}
			ps = append(ps, Part{partInstructions, hasBlock(t.path, mdMarkers)})
		}
	}
	return append(ps, Part{partMCP, o.each("windsurf")})
}

// vscode: guard and instructions live in Copilot's own folder.
func vscode(o Options, shell bool) []Part {
	ps := []Part{{partCommands, shell}}
	for _, t := range o.targets("vscode") {
		if t.kind == "owned" {
			c, _, _ := readFile(t.path)
			name := partInstructions
			if strings.HasSuffix(t.path, ".json") {
				name = partGuard
			}
			ps = append(ps, Part{name, c != "" && (c == t.owned || strings.Contains(c, "ocluso")) && runnable(o.Bin)})
		}
	}
	return append(ps, Part{partMCP, o.each("vscode")})
}

// newer are opencode, JetBrains (Junie), Zed, Cline, Amp and goose. Only Junie has a
// guard: the others have no hook that ocluso can rely on to refuse a command.
func newer(o Options, id string, shell bool) []Part {
	ps := []Part{{partCommands, shell}}
	guard, hasGuard, instr, hasInstr := true, false, true, false
	for _, t := range o.targets(id) {
		switch t.kind {
		case "json-junie-hooks":
			hasGuard = true
			guard = false
			if d := readJdoc(t.path); d != nil {
				es, _ := d.elements("hooks", "PreToolUse")
				guard = hooked(es, "junie-pre-tool-use")
			}
		case "block-md":
			hasInstr, instr = true, instr && hasBlock(t.path, mdMarkers)
		case "owned":
			c, _, _ := readFile(t.path)
			hasInstr, instr = true, instr && c != "" && strings.Contains(c, "ocluso")
		}
	}
	if hasGuard {
		ps = append(ps, Part{partGuard, guard})
	}
	if hasInstr {
		ps = append(ps, Part{partInstructions, instr})
	}
	return append(ps, Part{partMCP, o.each(id)})
}

// Tools reports every tool ocluso knows, connected or not.
func Tools(o Options) []Tool {
	H := func(p ...string) string { return filepath.Join(append([]string{o.Home}, p...)...) }
	det := Detected(o)
	entries := func(path, event string) []any {
		d := readJdoc(path)
		if d == nil {
			return nil
		}
		if off := d.at("disableAllHooks"); off != nil && off.kind == 't' {
			return nil
		}
		es, _ := d.elements("hooks", event)
		return es
	}

	shell := true
	for _, t := range o.targets("shell") {
		if t.kind == "owned" {
			c, _, _ := readFile(t.path)
			shell = shell && strings.Contains(c, o.shimDir())
		} else {
			shell = shell && hasBlock(t.path, shMarkers)
		}
	}
	settings := H(".claude", "settings.json")
	claude := []Part{
		{partCommands, hooked(entries(settings, "SessionStart"), "claude-session-start")},
		{partGuard, hooked(entries(settings, "PreToolUse"), "claude-pre-tool-use")},
		{partInstructions, hasBlock(H(".claude", "CLAUDE.md"), mdMarkers) && exists(H(".claude", "skills", "ocluso", "SKILL.md"))},
	}
	if exists(H(".claude.json")) { // setup leaves it to Claude Code to create this file
		claude = append(claude, Part{partMCP, serves(o.Home, "Claude Code")})
	}
	tools := []Tool{
		{ID: "shell", Name: "Shell", Parts: []Part{{partCommands, shell}}},
		{ID: "claude", Name: "Claude Code", Parts: claude},
		{ID: "codex", Name: "Codex", Parts: []Part{
			{partCommands, shell},
			{partGuard, hooked(entries(H(".codex", "hooks.json"), "PreToolUse"), "codex-pre-tool-use")},
			{partInstructions, hasBlock(H(".codex", "AGENTS.md"), mdMarkers)},
			{partMCP, serves(o.Home, "Codex")}}},
		{ID: "cursor", Name: "Cursor", Parts: []Part{
			{partCommands, shell},
			{partGuard, hooked(entries(H(".cursor", "hooks.json"), "beforeShellExecution"), "cursor-before-shell")},
			{partMCP, serves(o.Home, "Cursor")}}},
		{ID: "claude-desktop", Name: "Claude Desktop", Parts: []Part{{partMCP, serves(o.Home, "Claude Desktop")}}},
		{ID: "gemini", Name: "Gemini CLI", Parts: gemini(o, shell)},
		{ID: "windsurf", Name: "Windsurf", Parts: windsurf(o, shell)},
		{ID: "vscode", Name: "VS Code", Parts: vscode(o, shell)},
	}
	for _, id := range Components[8:] {
		t := Tool{ID: id, Name: ToolNames[id], Parts: newer(o, id, shell)}
		if id == "jetbrains" {
			t.Note = JetBrainsPaste(o.Bin)
		}
		tools = append(tools, t)
	}
	// A terminal left out on purpose is not something each tool lacks. All but
	// Claude Code get ocluso's commands from the shell file, so there they are
	// not counted, and the tool says what that means.
	leftOut := !shell && LeftOut(o, "shell")
	for i := range tools {
		t := &tools[i]
		if leftOut && UsesShell(t.ID) && len(t.Parts) > 1 && t.Parts[0].Name == partCommands {
			t.Parts = t.Parts[1:]
			if t.Note == "" {
				t.Note = NoShellNote
			}
		}
	}
	for i := range tools {
		t := &tools[i]
		t.Automatic = true
		ok, own := 0, 0
		for _, p := range t.Parts {
			if p.OK {
				ok++
				if p.Name != partCommands || t.ID == "claude" || t.ID == "shell" { // the others use the shell's
					own++
				}
			}
		}
		switch {
		case !det[t.ID] && own == 0:
			t.Status = "not_installed"
		case ok == len(t.Parts):
			t.Status = "connected"
		case own > 0:
			t.Status = "partial"
		default:
			t.Status = "missing"
		}
		if t.ID == "codex" && partOK(t.Parts, partGuard) {
			t.Note = "Codex runs the guard only after you approve it: type /hooks in Codex"
		}
		if t.Status == "connected" || t.Status == "not_installed" {
			continue
		}
		if t.ID == "shell" && leftOut { // nothing is missing, and a plain setup would not add it
			t.Note, t.Fix = LeftOutNote, "ocluso setup --only shell"
			continue
		}
		// Don't send anyone to a command that would change nothing.
		only := o
		only.Only = []string{t.ID}
		ch, err := PlanSetup(only)
		if usesShell := t.Parts[0].Name == partCommands && t.ID != "claude" && t.ID != "shell"; usesShell && !shell && err == nil {
			only.Only = []string{"shell", t.ID}
			ch, err = PlanSetup(only)
		}
		switch {
		case err != nil:
			t.Note = "one of its settings files can't be changed; `ocluso setup --only " + t.ID + " --dry-run` says which"
		case len(ch) == 0:
			t.Note = "setup has nothing to add: hooks or the ocluso entry were switched off or changed in " + t.Name + "'s settings"
		default:
			t.Fix = "ocluso setup --only " + strings.Join(only.Only, ",")
		}
	}
	return tools
}
