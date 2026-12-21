package setup

import (
	"fmt"
	"slices"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// MCPCommand is one server's command in a settings file.
type MCPCommand struct {
	Name   string
	Argv   []string // the program and its arguments
	Reason string   // why it can't be changed; "" if it can

	path []string
}

// argTexts returns a list of arguments as an app would pass them.
func argTexts(d *jdoc, args *jnode) (out []string) {
	if args == nil {
		return nil
	}
	for _, a := range args.elems {
		s, ok := text(d, a)
		if !ok {
			s = d.src[a.start:a.end] // a number: apps pass it as text
		}
		out = append(out, s)
	}
	return out
}

// MCPCommands lists the servers called name in src, the text of a settings
// file, that start with a command. As for MoveMCP, the file must be plain JSON.
func MCPCommands(file, src, name string) ([]MCPCommand, error) {
	d, err := newJdoc(src)
	if err != nil {
		return nil, fmt.Errorf("%s is not plain JSON (comments?): edit it by hand", file)
	}
	if root, _ := d.root(); dupKey(root) {
		return nil, fmt.Errorf("%s has the same setting twice: edit it by hand", file)
	}
	var out []MCPCommand
	for _, root := range serverRoots(d) {
		obj := d.at(root...)
		if obj == nil || obj.kind != '{' {
			continue
		}
		for _, m := range obj.members {
			cmd, _ := text(d, child(m.val, "command"))
			if m.key != name || cmd == "" {
				continue
			}
			c := MCPCommand{Name: m.key, Argv: append([]string{cmd}, argTexts(d, child(m.val, "args"))...), path: append(append([]string{}, root...), m.key)}
			if dupKey(obj) {
				c.Reason = "the file lists a server twice; edit it by hand"
			} else if dupKey(m.val) {
				c.Reason = "the entry has the same setting twice; edit it by hand"
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// SetArg replaces argument i of the command (0 is the program) and leaves
// every other byte of src as it is. It fails if the command changed since it
// was listed.
func (c MCPCommand) SetArg(src string, i int, to string) (string, error) {
	d, err := newJdoc(src)
	if err != nil {
		return "", err
	}
	cmd, _ := text(d, child(d.at(c.path...), "command"))
	args := child(d.at(c.path...), "args")
	if c.Reason != "" || i < 1 || args == nil || i > len(args.elems) || !slices.Equal(append([]string{cmd}, argTexts(d, args)...), c.Argv) {
		return "", fmt.Errorf("%s changed while it was being read; nothing was written, try again", c.Name)
	}
	n := args.elems[i-1]
	return applyEdits(d, []edit{{n.start, n.end, quoteJSON(to)}})
}

// Launch returns how the server starts through mcp-run in src. ok is false if
// it doesn't.
func (c MCPCommand) Launch(src string) (l store.MCPLaunch, ok bool) {
	if ls := Launches(src, MCPServer{path: c.path}); len(ls) == 1 {
		return ls[0], true
	}
	return l, false
}
