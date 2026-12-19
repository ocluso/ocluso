package setup

import "strings"

// All JSON edits go through jdoc (byte-exact splicing), so the rest of the
// user's file - formatting, escapes, odd indentation - is never touched.

// --- Claude Code ~/.claude/settings.json -----------------------------------

func isOurClaudeEntry(e any) bool {
	o, ok := e.(*Obj)
	if !ok {
		return false
	}
	hs, _ := o.M["hooks"].([]any)
	for _, h := range hs {
		c := strField(h, "command")
		if strings.Contains(c, "ocluso") && strings.Contains(c, " hook claude-") {
			return true
		}
	}
	return false
}

// hookSeconds limits how long a tool waits for ocluso. Claude Code, Codex,
// Cursor and Devin count in seconds; the default is up to ten minutes.
const hookSeconds = 10

func claudeHookEntry(matcher, cmd string) *Obj {
	h := NewObj()
	h.Set("type", "command")
	h.Set("command", cmd)
	h.Set("timeout", hookSeconds)
	e := NewObj()
	if matcher != "" {
		e.Set("matcher", matcher)
	}
	e.Set("hooks", []any{h})
	return e
}

func claudeSettingsAdd(d *jdoc, bin string, ck *keySet) error {
	if err := d.upsertElem([]string{"hooks", "PreToolUse"}, claudeHookEntry("Bash|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit", hookCommand(bin, "claude-pre-tool-use")), isOurClaudeEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "SessionStart"}, claudeHookEntry("", hookCommand(bin, "claude-session-start")), isOurClaudeEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "PostToolUseFailure"}, claudeHookEntry("Bash", hookCommand(bin, "claude-post-failure")), isOurClaudeEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "UserPromptSubmit"}, claudeHookEntry("", hookCommand(bin, "claude-prompt")), isOurClaudeEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "SessionEnd"}, claudeHookEntry("", hookCommand(bin, "claude-session-end")), isOurClaudeEntry, ck.add); err != nil {
		return err
	}
	if env := d.at("env"); env == nil || func() bool { _, m := env.member("OCLUSO_AGENT"); return m == nil }() {
		ck.add("env.OCLUSO_AGENT")
		return d.setMember([]string{"env"}, "OCLUSO_AGENT", "claude-code", ck.add)
	}
	return nil
}

func claudeSettingsRemove(d *jdoc, ck *keySet) bool {
	changed := false
	for _, ev := range []string{"PreToolUse", "SessionStart", "PostToolUseFailure", "UserPromptSubmit", "SessionEnd"} {
		removed, empty := d.removeElems([]string{"hooks", ev}, isOurClaudeEntry)
		if removed {
			changed = true
			if empty && ck.has("hooks."+ev) {
				d.removeMember([]string{"hooks"}, ev)
			}
		}
	}
	if changed && d.isEmptyObj("hooks") && ck.has("hooks") {
		d.removeMember(nil, "hooks")
	}
	if env := d.at("env"); env != nil && (ck == nil || ck.has("env.OCLUSO_AGENT")) {
		if _, m := env.member("OCLUSO_AGENT"); m != nil && d.src[m.val.start:m.val.end] == `"claude-code"` {
			d.removeMember([]string{"env"}, "OCLUSO_AGENT")
			changed = true
			if d.isEmptyObj("env") && ck.has("env") {
				d.removeMember(nil, "env")
			}
		}
	}
	return changed
}

// --- Codex ~/.codex/hooks.json ----------------------------------------------

func isOurCodexEntry(e any) bool {
	o, ok := e.(*Obj)
	if !ok {
		return false
	}
	hs, _ := o.M["hooks"].([]any)
	for _, h := range hs {
		c := strField(h, "command")
		if strings.Contains(c, "ocluso") && strings.Contains(c, " hook codex-") {
			return true
		}
	}
	return false
}

// codexHooksAdd appends to the user's hooks: Codex remembers approvals by
// position, so existing entries must not move.
func codexHooksAdd(d *jdoc, bin string, ck *keySet) error {
	if err := d.upsertElem([]string{"hooks", "PreToolUse"}, claudeHookEntry("^Bash$", hookCommand(bin, "codex-pre-tool-use")), isOurCodexEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "SessionStart"}, claudeHookEntry("", hookCommand(bin, "codex-session-start")), isOurCodexEntry, ck.add); err != nil {
		return err
	}
	if err := d.upsertElem([]string{"hooks", "PostToolUse"}, claudeHookEntry("^Bash$", hookCommand(bin, "codex-post-tool-use")), isOurCodexEntry, ck.add); err != nil {
		return err
	}
	return d.upsertElem([]string{"hooks", "UserPromptSubmit"}, claudeHookEntry("", hookCommand(bin, "codex-prompt")), isOurCodexEntry, ck.add)
}

func codexHooksRemove(d *jdoc, ck *keySet) bool {
	changed := false
	for _, ev := range []string{"PreToolUse", "SessionStart", "PostToolUse", "UserPromptSubmit"} {
		removed, empty := d.removeElems([]string{"hooks", ev}, isOurCodexEntry)
		changed = changed || removed
		if removed && empty && ck.has("hooks."+ev) {
			d.removeMember([]string{"hooks"}, ev)
		}
	}
	if changed && d.isEmptyObj("hooks") && ck.has("hooks") {
		d.removeMember(nil, "hooks")
	}
	return changed
}

// --- MCP server registration (~/.claude.json, ~/.cursor/mcp.json) ----------

func isOurMCP(v any) bool {
	cmd := strField(v, "command")
	if o, ok := v.(*Obj); ok { // opencode writes the program and its arguments as one list
		if l, ok := o.M["command"].([]any); ok && len(l) > 0 {
			cmd, _ = l[0].(string)
		}
	}
	return strings.HasSuffix(cmd, "ocluso")
}

func (d *jdoc) memberValue(path []string, key string) (any, bool) {
	obj := d.at(path...)
	if obj == nil || obj.kind != '{' {
		return nil, false
	}
	_, m := obj.member(key)
	if m == nil {
		return nil, false
	}
	v, err := ParseJSON([]byte(d.plain()[m.val.start:m.val.end]))
	return v, err == nil
}

// ourRoot finds where the file lists ocluso's server, if it does.
func ourRoot(d *jdoc, kind string) (root []string, existing any, ok bool) {
	for _, r := range mcpRoots(kind, d) {
		if v, found := d.memberValue(r, "ocluso"); found {
			return r, v, true
		}
	}
	return mcpRoots(kind, d)[0], nil, false
}

func mcpAdd(d *jdoc, kind, bin, agentName string, ck *keySet) (string, error) {
	root, existing, ok := ourRoot(d, kind)
	if ok && !isOurMCP(existing) {
		return "an MCP server named \"ocluso\" already exists; left unchanged", nil
	}
	s := mcpEntry(kind, root, bin, agentName)
	if ok && string(MarshalJSON(existing, "  ")) == string(MarshalJSON(s, "  ")) {
		return "", nil
	}
	return "", d.setMember(root, "ocluso", s, ck.add)
}

func mcpRemove(d *jdoc, kind string, ck *keySet) bool {
	root, v, ok := ourRoot(d, kind)
	if !ok || !isOurMCP(v) {
		return false
	}
	d.removeMember(root, "ocluso")
	for n := len(root); n > 0; n-- { // what we made and nothing else is in goes too
		if !d.isEmptyObj(root[:n]...) || !ck.has(strings.Join(root[:n], ".")) {
			break
		}
		d.removeMember(root[:n-1], root[n-1])
	}
	return true
}

// --- Cursor ~/.cursor/hooks.json -------------------------------------------

func isOurCursorHook(e any) bool {
	c := strField(e, "command")
	return strings.Contains(c, "ocluso") && strings.Contains(c, " hook cursor-")
}

func cursorHooksAdd(d *jdoc, bin string, ck *keySet) error {
	if _, ok := d.memberValue(nil, "version"); !ok {
		ck.add("version")
		if err := d.setMember(nil, "version", 1, nil); err != nil {
			return err
		}
	}
	for _, h := range cursorEvents {
		e := NewObj()
		e.Set("command", hookCommand(bin, h[1]))
		e.Set("timeout", hookSeconds)
		if h[1] == "cursor-after-tool" {
			e.Set("matcher", "Shell")
		}
		if err := d.upsertElem([]string{"hooks", h[0]}, e, isOurCursorHook, ck.add); err != nil {
			return err
		}
	}
	return nil
}

var cursorEvents = [][2]string{{"beforeShellExecution", "cursor-before-shell"}, {"beforeSubmitPrompt", "cursor-prompt"}, {"postToolUse", "cursor-after-tool"}, {"postToolUseFailure", "cursor-after-tool"}}

func cursorHooksRemove(d *jdoc, ck *keySet) bool {
	changed := false
	for _, h := range cursorEvents {
		removed, empty := d.removeElems([]string{"hooks", h[0]}, isOurCursorHook)
		changed = changed || removed
		if removed && empty && ck.has("hooks."+h[0]) {
			d.removeMember([]string{"hooks"}, h[0])
		}
	}
	if !changed {
		return false
	}
	if d.isEmptyObj("hooks") && ck.has("hooks") {
		d.removeMember(nil, "hooks")
		if ck.has("version") {
			d.removeMember(nil, "version")
		}
	}
	return true
}
