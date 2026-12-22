package cli

import (
	"encoding/json"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// startJSON is `start --dry-run --json`: what `start --yes` would do, for the
// app's first screen. Names only.
func startJSON(w io.Writer, f *store.File, ks []*startKey, changes []setup.Change, env *convertPlan, move []startMCP, left []string) error {
	type key struct {
		Name     string     `json:"name"`
		File     string     `json:"file"`
		Line     int        `json:"line"`
		Action   string     `json:"action"` // move | keep
		Commands []string   `json:"commands,omitempty"`
		Reason   string     `json:"reason,omitempty"` // why it stays
		Ask      bool       `json:"ask,omitempty"`    // it can move once the user says what uses it
		Plain    bool       `json:"plain,omitempty"`  // the file holds the key itself
		Seal     *startSeal `json:"seal,omitempty"`   // can it be Sealed from the start; only for keys that can move, on a Mac
		Danger   string     `json:"danger,omitempty"` // why it can do real damage ("called PROD", "a live Stripe key"); the app suggests a level from it
	}
	type mcp struct {
		Server string   `json:"server"`
		App    string   `json:"app"`
		File   string   `json:"file"`
		Keys   []string `json:"keys"`
	}
	type envFile struct {
		File string   `json:"file"`
		Vars []string `json:"vars"`
	}
	out := struct {
		Keys  []key     `json:"keys"`  // in shell files
		Tools []string  `json:"tools"` // shell, claude… that would be connected; empty if all are
		Files int       `json:"files"` // how many settings files that changes
		MCP   []mcp     `json:"mcp"`   // servers whose keys would move
		Env   []envFile `json:"env"`   // of the folder it runs in
		Left  []string  `json:"left"`  // what else was found and stays as it is, and why
		Guess []string  `json:"guess"` // installed programs that often use a key
	}{Guess: append([]string{}, startGuesses()...), Keys: []key{}, Tools: []string{}, Files: len(changes), MCP: []mcp{}, Env: []envFile{}, Left: append([]string{}, left...)}
	seals := startSeals(f, ks, env, move)
	for _, k := range ks {
		v := key{Name: k.Name, File: k.File, Line: k.Line, Action: "move", Commands: k.commands, Reason: k.skip, Ask: k.skip == unlinked, Plain: k.Kind == "literal", Seal: seals[k]}
		if v.Reason != "" {
			v.Action = "keep"
		}
		if v.Reason == "" || v.Ask { // one that can move, now or once the user says what uses it
			v.Danger = sensitive(&store.Token{Name: k.Name}, k.Value)
		}
		out.Keys = append(out.Keys, v)
	}
	for _, c := range changes {
		if !contains(out.Tools, c.Component) {
			out.Tools = append(out.Tools, c.Component)
		}
	}
	for _, m := range move {
		v := mcp{Server: printable(m.srv.Name), App: mcpApp(m.file), File: m.file, Keys: []string{}}
		for _, k := range m.srv.Keys {
			v.Keys = append(v.Keys, k.Name)
		}
		out.MCP = append(out.MCP, v)
	}
	if env != nil {
		for _, cf := range env.Files {
			v := envFile{File: cf.File, Vars: []string{}}
			for _, c := range cf.Changes {
				if c.Action == "store" || c.Action == "reuse" {
					v.Vars = append(v.Vars, c.Var)
				}
			}
			out.Env = append(out.Env, v)
		}
	}
	return json.NewEncoder(w).Encode(out)
}

// The usual variable for services the generic provider table has none for.
var usualName = map[string]string{
	"github": "GITHUB_TOKEN", "gitlab": "GITLAB_TOKEN", "openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
	"gemini": "GEMINI_API_KEY", "aws": "AWS_ACCESS_KEY_ID",
}

// cmdDetect reads a key on stdin and says which service it is for, what to call
// it and which programs use it, so that adding one in the app takes a paste.
// Nothing is stored, and the key is not repeated.
func (a *App) cmdDetect([]string) error {
	b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<16))
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	return json.NewEncoder(a.Stdout).Encode(detectKey(f, strings.TrimSpace(string(b))))
}

type detected struct {
	Provider string   `json:"provider,omitempty"`
	Label    string   `json:"label,omitempty"`
	Name     string   `json:"name,omitempty"` // free to use
	Commands []string `json:"commands,omitempty"`
	Taken    string   `json:"taken,omitempty"`  // the key that has the usual name already
	Old      string   `json:"old,omitempty"`    // the key this is a replaced value of
	Source   string   `json:"source,omitempty"` // not a key but a reference: the secret manager it points to
}

var variableRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// referenceTo names the secret manager a pasted text points to, such as
// op://Private/GitHub/token or an item's private link.
func referenceTo(text string) string {
	if scheme, _, ok := strings.Cut(text, "://"); ok && sources.ByID(scheme) != nil {
		return sources.ByID(scheme).Name
	}
	if strings.HasPrefix(text, "https://start.1password.com/open/i") {
		return "1Password"
	}
	return ""
}

func detectKey(f *store.File, value string) detected {
	if from := referenceTo(value); from != "" {
		out := detected{Source: from}
		path, _, _ := strings.Cut(value, "?")
		if n := path[strings.LastIndexAny(path, "/#")+1:]; variableRe.MatchString(n) && f.Get(n) == nil && f.ByEnv(n) == nil {
			out.Name = n
		}
		return out
	}
	out := detected{Provider: checks.Detect(value)}
	if t, _ := f.Retired(value); t != nil {
		out.Old = t.Name
	}
	env := usualName[out.Provider]
	for _, p := range checks.All() {
		if p.Name == out.Provider {
			out.Label = p.Label
			if env == "" && len(p.Envs) > 0 {
				env = p.Envs[0]
			}
		}
	}
	used := func(n string) *store.Token {
		if t := f.Get(n); t != nil {
			return t
		}
		return f.ByEnv(n)
	}
	switch t := used(env); {
	case env == "":
	case t == nil:
		out.Name = env
		for _, c := range usualCommands[env] {
			if _, err := exec.LookPath(c); err == nil {
				out.Commands = append(out.Commands, c)
			}
		}
	default: // those programs already get the other one
		out.Taken = t.Name
		for _, suffix := range []string{"_2", "_3", "_4", "_5", "_6", "_7", "_8", "_9"} {
			if used(env+suffix) == nil {
				out.Name = env + suffix
				break
			}
		}
	}
	return out
}
