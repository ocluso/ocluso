package setup

import (
	"regexp"
	"strings"
)

var mcpParents = map[string]bool{"mcpServers": true, "servers": true, "context_servers": true, "amp.mcpServers": true, "mcp": true}

// MCPLines returns the first and the last line of a server's entry in a
// settings file, to show that part of it. folder is the project it was added
// for in ~/.claude.json, or "". ok is false if it isn't found.
func MCPLines(path, src, name, folder string) (from, to int, ok bool) {
	line := func(at int) int { return strings.Count(src[:at], "\n") + 1 }
	switch {
	case strings.HasSuffix(path, ".toml"):
		n := regexp.QuoteMeta(name)
		mine := regexp.MustCompile(`^\s*\[\s*mcp_servers\s*\.\s*(?:` + n + `|"` + n + `"|'` + n + `')\s*[.\]]`)
		last := 0
		for i, l := range strings.Split(src, "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "[") {
				if mine.MatchString(l) {
					if from == 0 {
						from = i + 1
					}
					last = 1
				} else {
					last = 0
				}
			}
			if last == 1 && t != "" && !strings.HasPrefix(t, "#") {
				to = i + 1
			}
		}
		return from, to, from > 0
	case strings.HasSuffix(path, ".yaml"), strings.HasSuffix(path, ".yml"):
		mine := regexp.MustCompile(`^(\s+)["']?` + regexp.QuoteMeta(name) + `["']?\s*:\s*(?:#.*)?$`)
		indent := -1
		for i, l := range strings.Split(src, "\n") {
			t := strings.TrimSpace(l)
			if from == 0 {
				if m := mine.FindStringSubmatch(l); m != nil {
					from, to, indent = i+1, i+1, len(m[1])
				}
			} else if t != "" {
				if len(l)-len(strings.TrimLeft(l, " \t")) <= indent {
					break
				}
				to = i + 1
			}
		}
		return from, to, from > 0
	}
	loose, err := relaxJSON(src)
	if err != nil {
		return 0, 0, false
	}
	d, err := newJdoc(loose)
	if err != nil || d.src != loose {
		return 0, 0, false
	}
	root, _ := d.root()
	find := func(n *jnode) bool {
		for _, m := range n.members {
			if m.key == name {
				from, to, ok = line(m.keyStart), line(m.val.end), true
				return true
			}
		}
		return false
	}
	var in func(n *jnode) bool
	in = func(n *jnode) bool {
		if n == nil || n.kind != '{' {
			return false
		}
		for _, m := range n.members {
			if mcpParents[m.key] && m.val.kind == '{' && (find(m.val) || m.key == "mcp" && in(m.val)) {
				return true
			}
		}
		return false
	}
	if folder != "" && strings.HasSuffix(path, ".claude.json") {
		return from, to, in(d.at("projects", folder)) && ok
	}
	in(root)
	return from, to, ok
}
