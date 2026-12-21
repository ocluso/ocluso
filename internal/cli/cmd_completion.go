package cli

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Each shell asks `ocluso _complete WORD...` what can stand in place of the
// last word. The answer is one choice per line, with a tab and a description,
// or one of these: ":files", ":dirs", or ":nested N" (word N, counted from
// "ocluso" = 1, starts another command line). Nothing is evaluated.

var completionScripts = map[string]struct{ doc, functions, on string }{
	"zsh": {`#compdef ocluso
# In ~/.zshrc, after compinit:  eval "$(ocluso completion zsh)"     (ocluso setup does this for you)
`, `_ocluso() {
  emulate -L zsh
  local line
  local -a lines names shown
  lines=("${(@f)$(command ocluso _complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
  case $lines[1] in
    :files) _files; return ;;
    :dirs) _files -/; return ;;
    ":nested "*)
      local n=${lines[1]#:nested }
      words=("${(@)words[n,-1]}")
      (( CURRENT -= n - 1 ))
      _normal
      return ;;
  esac
  for line in $lines; do
    names+=("${line%%$'\t'*}")
    if [[ $line == *$'\t'* ]]; then shown+=("${(r:22:)line%%$'\t'*}  ${line#*$'\t'}"); else shown+=("$line"); fi
  done
  (( $#names )) && compadd -l -d shown -a names
}
# For a zsh without compinit.
_ocluso_old() {
  emulate -L zsh
  local -a w
  local n
  read -cA w
  read -cn n
  reply=("${(@)${(@f)$(command ocluso _complete "${(@)w[2,n]}" 2>/dev/null)}%%$'\t'*}")
  reply=(${reply:#:*})
}
`, `if [ "${funcstack[1]}" = _ocluso ]; then _ocluso "$@"; elif (( $+functions[compdef] )); then compdef _ocluso ocluso; else compctl -K _ocluso_old + -f ocluso; fi
`},
	"bash": {`# In ~/.bashrc:  eval "$(ocluso completion bash)"     (ocluso setup does this for you)
`, `_ocluso() {
  local line n
  COMPREPLY=()
  while IFS= read -r line; do
    case "$line" in
      :files) COMPREPLY=(); return ;;
      :dirs) while IFS= read -r line; do COMPREPLY+=("$line"); done < <(compgen -d -- "${COMP_WORDS[COMP_CWORD]}"); compopt -o filenames 2>/dev/null; return ;;
      ":nested "*)
        n=$((${line#:nested } - 1))
        if declare -F _command_offset >/dev/null; then _command_offset "$n"
        elif [ "$COMP_CWORD" -eq "$n" ]; then COMPREPLY=($(compgen -c -- "${COMP_WORDS[COMP_CWORD]}")); fi
        return ;;
    esac
    line="${line%%$'\t'*}"
    case "$line" in *[!A-Za-z0-9_./@%+=:,-]*) printf -v line %q "$line" ;; esac
    COMPREPLY+=("$line")
  done < <(command ocluso _complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)
}
`, `complete -o default -F _ocluso ocluso
`},
	"fish": {`# ocluso completion fish > ~/.config/fish/completions/ocluso.fish     (ocluso setup does this for you)
`, `function __ocluso_complete
    set -l words (commandline -opc)
    set -l cur (commandline -ct)
    set -e words[1]
    set -l found (command ocluso _complete $words "$cur" 2>/dev/null)
    switch "$found[1]"
        case ':files'
            __fish_complete_path "$cur"
        case ':dirs'
            __fish_complete_directories "$cur"
        case ':nested *'
            set -l n (string replace ':nested ' '' -- $found[1])
            set -l all ocluso $words
            complete -C (string join ' ' -- (string escape -- $all[$n..-1]) "$cur")
        case '*'
            printf '%s\n' $found
    end
end
`, `complete -c ocluso -f -a '(__ocluso_complete)'
`},
}

func (a *App) cmdCompletion(in []string) error {
	p, err := parse(in, []spec{{"functions", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 || completionScripts[p.pos[0]].on == "" {
		return usagef("say which shell: zsh, bash or fish. `ocluso setup` switches it on for you")
	}
	s := completionScripts[p.pos[0]]
	if p.has("functions") {
		a.printf("%s", s.functions)
		return nil
	}
	a.printf("%s%s%s", s.doc, s.functions, s.on)
	return nil
}

type tabChoice struct{ word, about string }

func (a *App) cmdComplete(in []string) {
	for _, c := range a.complete(in) {
		if c.about != "" {
			a.printf("%s\t%s\n", c.word, c.about)
		} else {
			a.printf("%s\n", c.word)
		}
	}
}

func only(w string) []tabChoice { return []tabChoice{{w, ""}} }

func (a *App) complete(in []string) []tabChoice {
	cur := ""
	if len(in) > 0 {
		cur = in[len(in)-1]
	}
	if len(in) <= 1 {
		var out []tabChoice
		for _, c := range commands {
			if c.group != "" {
				out = append(out, tabChoice{c.name, c.short})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].word < out[j].word })
		out = matching(out, cur)
		for _, c := range commands { // other spellings only once they are being typed
			for _, x := range c.aliases {
				if len(out) == 0 && c.group != "" && strings.HasPrefix(x, cur) {
					out = append(out, tabChoice{x, c.short})
				}
			}
		}
		return out
	}
	c := findCommand(in[0])
	if c == nil || c.takes == "raw" {
		return only(":files")
	}
	// Walk the words before the cursor. bash hands over "--opt=x" in three.
	words := in[1 : len(in)-1]
	if len(words) > 1 && words[len(words)-1] == "=" {
		words = words[:len(words)-1]
	} else if cur == "=" {
		cur = ""
	}
	pos, seen := []string{}, map[string]bool{}
	var pending *option
	for i, w := range words {
		switch {
		case pending != nil:
			pending = nil
		case w == "--" && c.nested:
			return only(fmt.Sprintf(":nested %d", i+4))
		case strings.HasPrefix(w, "-"):
			name, _, has := strings.Cut(strings.TrimLeft(w, "-"), "=")
			if o := c.option(name); o != nil {
				seen[o.long] = true
				if o.arg != "" && !has && (!strings.HasPrefix(o.arg, "[") || i+1 < len(in)-1 && in[i+2] == "=") {
					pending = o
				}
			}
		case c.nested:
			return only(fmt.Sprintf(":nested %d", i+3))
		default:
			pos = append(pos, w)
		}
	}
	if pending != nil {
		return a.optionValues(pending, "", cur)
	}
	if strings.HasPrefix(cur, "-") {
		if name, v, ok := strings.Cut(strings.TrimLeft(cur, "-"), "="); ok {
			if o := c.option(name); o != nil {
				return a.optionValues(o, strings.TrimSuffix(cur, v), v)
			}
		}
		var out []tabChoice
		for _, o := range c.opts {
			if !seen[o.long] || strings.Contains(o.arg, ",") {
				out = append(out, tabChoice{"--" + o.long, o.help})
			}
		}
		if c.nested {
			out = append(out, tabChoice{"--", "the command follows"})
		}
		return matching(append(out, tabChoice{"--help", "options and examples"}), cur)
	}
	if c.nested {
		if c.name == "run" {
			return only(fmt.Sprintf(":nested %d", len(in)+1))
		}
		return only(":files")
	}
	kind := c.takes
	switch {
	case len(pos) > 0 && c.name == "project" && pos[0] == "init", len(pos) == 0 && c.name == "use":
		kind = "names"
	case len(pos) > 0 && c.name == "shims":
		kind = "commands"
	case c.name == "mcp" && len(pos) == 0:
		kind = "add"
	case c.name == "mcp" && len(pos) == 1:
		kind = "tools"
	case len(pos) == 1 && c.name == "kube" && pos[0] == "restore":
		kind = "logins"
	case len(pos) == 1 && c.name == "kube" && strings.HasSuffix(pos[0], "protect"):
		kind = "contexts"
	case len(pos) == 1 && c.name == "kube" && pos[0] == "allow":
		kind = "files"
	case len(pos) > 0 && c.name == "kube":
		kind = ""
	case len(pos) == 0 && c.name == "logins":
		kind = "login-verbs"
	case len(pos) > 0 && c.name == "logins":
		kind = "login-tools"
	case len(pos) > 0 && c.name == "mcp-keys":
		kind = "servers"
	case len(pos) == 1 && c.name == "send":
		kind = "places"
	case len(pos) > 0 && (c.name == "rotate" || c.name == "edit" || c.name == "rm" || c.name == "copy" || c.name == "send" || c.name == "login" || c.name == "map" || c.name == "unmap" || c.name == "completion" || c.name == "project"):
		kind = ""
	}
	out := a.values(kind, cur)
	if len(out) == 0 && cur == "" { // nothing to name: show what else there is
		for _, o := range c.opts {
			out = append(out, tabChoice{"--" + o.long, o.help})
		}
	}
	return out
}

// optionValues completes the last item of a comma-separated value.
func (a *App) optionValues(o *option, before, cur string) []tabChoice {
	if strings.Contains(o.arg, ",") {
		if i := strings.LastIndexByte(cur, ','); i >= 0 {
			before, cur = before+cur[:i+1], cur[i+1:]
		}
	}
	if o.long == "env" && o.arg == "VAR=NAME" {
		v, n, ok := strings.Cut(cur, "=")
		if !ok {
			return nil
		}
		before, cur = before+v+"=", n
		return prefixed(a.values("names", cur), before)
	}
	return prefixed(a.values(o.values, cur), before)
}

func prefixed(l []tabChoice, before string) []tabChoice {
	for i := range l {
		if l[i].word[0] != ':' {
			l[i].word = before + l[i].word
		}
	}
	return l
}

func matching(l []tabChoice, cur string) []tabChoice {
	out := []tabChoice{}
	for _, c := range l {
		if strings.HasPrefix(strings.ToLower(c.word), strings.ToLower(cur)) {
			out = append(out, c)
		}
	}
	return out
}

// values lists what a kind of argument can be. Names come from the metadata;
// the keychain is not touched.
func (a *App) values(kind, cur string) []tabChoice {
	var out []tabChoice
	add := func(words ...string) {
		for _, w := range words {
			out = append(out, tabChoice{w, ""})
		}
	}
	f, _ := a.load()
	switch kind {
	case "", "any":
		return nil
	case "files", "dirs":
		return only(":" + kind)
	case "names":
		if f != nil {
			for _, t := range f.Tokens {
				if keyring.ValidateName(t.Name) == nil {
					about := strings.Join(t.Commands, ", ")
					if t.Kube != nil {
						about = "Kubernetes login"
					} else if isTouch(t) {
						about = strings.Trim("Touch ID, "+about, ", ")
					}
					for _, p := range checks.All() {
						if p.Name == t.Provider {
							about = strings.Trim(p.Label+", "+about, ", ")
						}
					}
					out = append(out, tabChoice{t.Name, about})
				}
			}
		}
	case "vars":
		if f != nil {
			set := map[string]bool{}
			for _, v := range f.AllEnvNames() {
				set[v] = true
			}
			add(keys(set)...)
		}
	case "places":
		set := map[string]bool{}
		if f != nil {
			for _, t := range f.Tokens {
				for _, c := range t.Copies {
					if !c.ByHand() && shellQuoteIf(c.Place) == c.Place {
						set[c.Place] = true
					}
				}
			}
		}
		add(keys(set)...)
		out = append(out, tabChoice{"github:", "github:OWNER/REPO"})
		for _, s := range sites {
			out = append(out, tabChoice{s.id + ":", s.form})
		}
	case "providers":
		for _, p := range checks.All() {
			out = append(out, tabChoice{p.Name, p.Label})
		}
	case "commands":
		set := map[string]bool{"gh": true, "git": true, "npm": true, "tofu": true, "terraform": true, "docker": true, "python3": true, "aws": true, "glab": true}
		if f != nil {
			for _, c := range f.Commands() {
				set[c] = true
			}
		}
		add(keys(set)...)
	case "agents":
		add("claude-code", "codex", "cursor", "gemini-cli", "copilot", "grok", "antigravity", "kiro", "augment", "opencode", "aider", "amp", "junie", "zed", "cline", "goose")
	case "levels":
		add(store.Levels...)
	case "tools":
		add(setup.Components...)
	case "help":
		add("all", "exit-codes")
		for _, c := range commands {
			if c.group != "" {
				out = append(out, tabChoice{c.name, c.short})
			}
		}
	case "approved":
		if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
			set := map[string]bool{}
			for p := range tr.Projects {
				set[filepath.Dir(p)] = true
			}
			for p := range tr.EnvFiles {
				set[filepath.Dir(p)] = true
			}
			for p := range tr.Files { // approved one by one
				set[p] = true
			}
			for _, d := range keys(set) {
				if printable(d) == d {
					add(d)
				}
			}
		}
		if out = matching(out, cur); len(out) == 0 {
			return only(":dirs")
		}
	case "servers":
		for _, file := range setup.MCPFiles(config.Home()) {
			servers, _ := setup.ScanMCP(file)
			for _, s := range servers {
				if printable(s.Name) == s.Name && s.Name != "" && s.Name[0] != ':' {
					add(s.Name)
				}
			}
		}
	case "aws":
		ps, _ := awsprofile.Profiles(config.Home())
		for _, p := range ps {
			if printable(p.Name) == p.Name && p.Name != "" {
				add(p.Name)
			}
		}
	case "logins":
		if f != nil {
			for _, t := range f.Tokens {
				if t.Kube != nil {
					out = append(out, tabChoice{t.Name, t.Kube.User})
				}
			}
		}
	case "login-verbs":
		add("move", "restore", "drop")
	case "login-tools":
		add(loginMoves...)
	case "contexts": // of logins already in ocluso; asking kubectl at every Tab is too slow
		if f != nil {
			set := map[string]bool{}
			for _, t := range f.Tokens {
				if t.Kube != nil {
					for _, c := range t.Kube.Clusters {
						set[c.Context] = printable(c.Context) == c.Context
					}
				}
			}
			for _, c := range f.Settings.KubeProtected {
				set[c.Context] = printable(c.Context) == c.Context
			}
			for _, c := range keys(set) {
				if set[c] && c != "" && c[0] != ':' {
					add(c)
				}
			}
		}
	default:
		add(strings.Split(kind, "|")...)
	}
	return matching(out, cur)
}
