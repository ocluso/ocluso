package setup

import (
	"errors"
	"fmt"
	"strings"
)

// WrappedServers lists the servers in src that MoveMCP made start through
// ocluso, each with its place in the file.
func WrappedServers(file, src string) ([]MCPServer, error) {
	d, err := newJdoc(src)
	if err != nil {
		return nil, fmt.Errorf("%s is not plain JSON", file)
	}
	var out []MCPServer
	for _, root := range serverRoots(d) {
		obj := d.at(root...)
		if obj == nil || obj.kind != '{' {
			continue
		}
		for _, m := range obj.members {
			if !launches(d, child(m.val, "args")) {
				continue
			}
			s := MCPServer{File: file, Name: m.key, path: append(append([]string{}, root...), m.key)}
			if dupKey(obj) || dupKey(m.val) {
				s.Reason = "the file has the same setting twice"
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// PutBackMCP is the opposite of MoveMCP: the given servers start by themselves
// again, with the values (by token name) in place of the placeholders. Only
// the strings that change are touched.
func PutBackMCP(src string, servers []MCPServer, values map[string]string) (string, error) {
	d, err := newJdoc(src)
	if err != nil {
		return "", err
	}
	var edits []edit
	missing := ""
	fill := func(n *jnode) {
		s, ok := text(d, n)
		if !ok || !PlaceholderRe.MatchString(s) {
			return
		}
		edits = append(edits, edit{n.start, n.end, quoteJSON(PlaceholderRe.ReplaceAllStringFunc(s, func(m string) string {
			name := PlaceholderRe.FindStringSubmatch(m)[1]
			v, ok := values[name]
			if !ok {
				missing = name
			}
			return v
		}))})
	}
	for _, s := range servers {
		e := d.at(s.path...)
		cmd, args := child(e, "command"), child(e, "args")
		if !launches(d, args) || cmd == nil {
			return "", fmt.Errorf("%s changed while it was being read", s.Name)
		}
		at := len(args.elems) // the program's place in the list, after "--"
		for i, a := range args.elems {
			if t, ok := text(d, a); ok && t == "--" {
				at = i + 1
				break
			}
		}
		if at >= len(args.elems) {
			return "", fmt.Errorf("%s does not say which program it starts", s.Name)
		}
		prog, rest := args.elems[at], args.elems[at+1:]
		if t, ok := text(d, prog); !ok || PlaceholderRe.MatchString(t) {
			return "", fmt.Errorf("%s does not say which program it starts", s.Name)
		}
		edits = append(edits, edit{cmd.start, cmd.end, d.src[prog.start:prog.end]})
		if len(rest) > 0 {
			edits = append(edits, edit{args.elems[0].start, rest[0].start, ""})
		} else {
			edits = append(edits, edit{args.start, args.end, "[]"})
		}
		for _, a := range rest {
			fill(a)
		}
		if env := child(e, "env"); env != nil {
			for _, m := range env.members {
				fill(m.val)
			}
		}
	}
	if missing != "" {
		return "", fmt.Errorf("there is no value for %s", missing)
	}
	out, err := applyEdits(d, edits)
	if err != nil {
		return "", err
	}
	after, err := newJdoc(out)
	if err != nil {
		return "", errors.New("the edited file would not be valid JSON; nothing was written")
	}
	for _, s := range servers {
		if launches(after, child(after.at(s.path...), "args")) {
			return "", fmt.Errorf("%s would still start through ocluso", s.Name)
		}
		if _, refers := s.Refers(out); refers {
			return "", fmt.Errorf("%s uses a key in a place ocluso doesn't fill in", s.Name)
		}
	}
	return out, nil
}

// PlaceholdersOf names the tokens in a launch, in order.
func PlaceholdersOf(argv []string, env map[string]string) (names []string) {
	all := strings.Join(argv, "\n")
	for _, v := range env {
		all += "\n" + v
	}
	seen := map[string]bool{}
	for _, m := range PlaceholderRe.FindAllStringSubmatch(all, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			names = append(names, m[1])
		}
	}
	return names
}
