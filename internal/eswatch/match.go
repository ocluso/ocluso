package eswatch

import (
	"path/filepath"
	"strings"
)

// Match is what a command does to the secrets it can reach, read from the
// words it was started with. It never looks at what the command printed.
type Match struct {
	Tool string `json:"tool"` // security | op | secret-tool
	// Verb is its command: find-generic-password, dump-keychain, interactive
	// (security -i), read, inject, item get, document get, lookup, search, or
	// "?" when its words were missing from eslogger's output.
	Verb  string `json:"verb"`
	Value bool   `json:"value"`          // it shows a value, or may: what security -i is told can't be seen
	Dump  bool   `json:"dump,omitempty"` // more than one item: a whole keychain, or commands that can't be seen
	// Item says which item, in words: "service X, account Y", "op://Private/x/y".
	// It is a name, never a value.
	Item string `json:"item,omitempty"`
	// Service is security's -s or secret-tool's "service" attribute: how
	// ocluso's own items are told apart.
	Service string `json:"service,omitempty"`
}

// Tool is the program a process runs, if it is one that reads secrets: by
// the file the system started, or by its signature, which a renamed copy keeps.
// argv[0] is never used: any program can give itself any name there.
func Tool(exe, signingID string) string {
	switch base := filepath.Base(exe); {
	case base == "security" || signingID == "com.apple.security":
		return "security"
	case base == "op" || signingID == "com.1password.op":
		return "op"
	case base == "secret-tool":
		return "secret-tool"
	}
	return ""
}

// MatchArgs reports what tool, started with args (args[0] is its own name),
// does. ok is false for anything that doesn't show a value, such as security
// find-generic-password without -w or -g: it tells whether an item is there.
func MatchArgs(tool string, args []string) (m Match, ok bool) {
	m.Tool = tool
	if len(args) == 0 {
		m.Verb, m.Value = "?", true
		return m, true
	}
	switch tool {
	case "security":
		return matchSecurity(m, args[1:])
	case "op":
		return matchOP(m, args[1:])
	case "secret-tool":
		return matchSecretTool(m, args[1:])
	}
	return m, false
}

// security [-hilqv] [-p prompt] command [options]
func matchSecurity(m Match, args []string) (Match, bool) {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-") && len(args[i]) > 1; i++ {
		flags := args[i][1:]
		if strings.Contains(flags, "i") {
			m.Verb, m.Value, m.Dump, m.Item = "interactive", true, true, "commands read from its input, which can't be seen"
			return m, true
		}
		if j := strings.IndexByte(flags, 'p'); j >= 0 && j == len(flags)-1 {
			i++ // the prompt
		}
	}
	if i >= len(args) {
		return m, false // its help
	}
	m.Verb = args[i]
	rest := args[i+1:]
	switch m.Verb {
	case "find-generic-password", "find-internet-password":
		o := getopt(rest, "acCdDGjlpPrst")
		if !o.set['w'] && !o.set['g'] {
			return m, false
		}
		m.Value = true
		m.Service = o.val['s']
		m.Item = words(
			"service", o.val['s'], "label", o.val['l'], "account", o.val['a'], "keychain", last(o.pos))
		if m.Item == "" {
			m.Item = "the first item that matches"
		}
		return m, true
	case "dump-keychain":
		o := getopt(rest, "")
		if !o.set['d'] {
			return m, false // names and attributes, no values
		}
		m.Value, m.Dump = true, true
		m.Item = "every item"
		if len(o.pos) > 0 {
			m.Item += " in " + strings.Join(o.pos, ", ")
		}
		return m, true
	}
	return m, false
}

// getopt reads short options the way security does: flags may be joined
// (-wa NAME), and a letter in takes gets the rest of its word or the next one.
type opts struct {
	set map[byte]bool
	val map[byte]string
	pos []string
}

func getopt(args []string, takes string) opts {
	o := opts{set: map[byte]bool{}, val: map[byte]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			o.pos = append(o.pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			o.pos = append(o.pos, a)
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			o.set[c] = true
			if strings.IndexByte(takes, c) < 0 {
				continue
			}
			if v := a[j+1:]; v != "" {
				o.val[c] = v
			} else if i+1 < len(args) {
				i++
				o.val[c] = args[i]
			}
			break
		}
	}
	return o
}

// The 1Password CLI. The same commands as the op() shell function refuses in
// agent shells (internal/setup/templates.go) and the guard's 1password-cli
// rule: read, inject, anything with --reveal or --no-masking, document get,
// and item get, create, edit and move with --fields, --format or --otp. What
// the OP_FORMAT variable does can't be seen here: eslogger is not asked for
// the environment.
var opTakes = map[string]bool{"--account": true, "--config": true, "--encoding": true, "--session": true, "--format": true,
	"--vault": true, "--fields": true, "--out-file": true, "-o": true, "--file-mode": true, "--env-file": true, "--template": true, "-i": true,
	"--categories": true, "--tags": true, "--title": true, "--category": true, "--url": true, "--generate-password": true}

func matchOP(m Match, args []string) (Match, bool) {
	var pos []string
	flag := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break // op run -- the command it runs
		}
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		k, v, has := strings.Cut(a, "=")
		if !has && opTakes[k] && i+1 < len(args) {
			i++
			v = args[i]
		}
		flag[k] = v
	}
	_, reveal := flag["--reveal"]
	_, nomask := flag["--no-masking"]
	verb := strings.Join(pos[:min(2, len(pos))], " ")
	switch {
	case len(pos) > 0 && (pos[0] == "read" || pos[0] == "inject"):
		m.Verb = pos[0]
		m.Item = strings.Join(pos[1:], " ")
		if pos[0] == "inject" {
			m.Item = firstOf(flag["-i"], flag["--in-file"], "a template on its input")
		}
	case len(pos) > 1 && (pos[0] == "document" || pos[0] == "documents") && pos[1] == "get":
		m.Verb = "document get"
		m.Item = words("document", at(pos, 2), "vault", flag["--vault"])
	case len(pos) > 1 && (pos[0] == "item" || pos[0] == "items") && isItemVerb(pos[1]):
		_, fields := flag["--fields"]
		_, format := flag["--format"]
		_, otp := flag["--otp"]
		if !reveal && !nomask && !fields && !format && !otp {
			return m, false // values stay hidden
		}
		m.Verb = "item " + pos[1]
		m.Item = words("item", at(pos, 2), "vault", flag["--vault"], "fields", flag["--fields"])
	case reveal || nomask:
		m.Verb = firstOf(verb, "op")
		m.Item = strings.Join(pos[min(2, len(pos)):], " ")
	default:
		return m, false
	}
	m.Value = true
	return m, true
}

func isItemVerb(v string) bool {
	return v == "get" || v == "show" || v == "create" || v == "edit" || v == "move" || v == "mv"
}

// secret-tool lookup|search attribute value ...
func matchSecretTool(m Match, args []string) (Match, bool) {
	var pos []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 || pos[0] != "lookup" && pos[0] != "search" {
		return m, false
	}
	m.Verb, m.Value = pos[0], true
	attrs := pos[1:]
	for i := 0; i+1 < len(attrs); i += 2 {
		if attrs[i] == "service" {
			m.Service = attrs[i+1]
		}
	}
	m.Item = strings.Join(attrs, " ")
	return m, true
}

// words joins label-value pairs whose value isn't empty: "service x, account y".
func words(kv ...string) string {
	var out []string
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			out = append(out, kv[i]+" "+kv[i+1])
		}
	}
	return strings.Join(out, ", ")
}

func last(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

func firstOf(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
