package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/record"
)

// ocluso knows many AI tools by what they set or by their program's name. One
// it doesn't know, and that says nothing, is taken for the person who started
// it. `ocluso agents add` names such a tool: what it starts from then on is an
// agent's, with all that goes with it.

func agentsFile() string { return filepath.Join(config.Dir(), "agents.json") }

type addedAgents struct {
	Programs map[string]string `json:"programs"` // program or app -> the name it has as an agent
}

// readAgents reads the AI tools the user named, held to ocluso's record of
// its settings (record.go): one that was removed by hand still counts.
func readAgents() (addedAgents, error) {
	s, err := readAgentsAsIs()
	if err != nil {
		return s, err
	}
	return agentsHeld(s), nil
}

func readAgentsAsIs() (addedAgents, error) {
	s := addedAgents{Programs: map[string]string{}}
	b, err := os.ReadFile(agentsFile())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil {
		return s, fmt.Errorf("can't read %s (%v); fix or delete it. The AI tools you added count as you until then", tilde(agentsFile()), err)
	}
	if s.Programs == nil {
		s.Programs = map[string]string{}
	}
	return s, nil
}

func writeAgents(s addedAgents) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := agentsFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, agentsFile()); err != nil {
		return err
	}
	updateRecord(func(r *record.Snapshot) { r.Agents = s.Programs })
	return nil
}

// typedIn are apps people have terminals in, in small letters. Marking one
// would turn the person into an agent there.
var typedIn = map[string]bool{"terminal": true, "iterm": true, "iterm2": true, "warp": true, "ghostty": true, "kitty": true, "wezterm": true, "alacritty": true, "hyper": true, "tabby": true, "rio": true,
	"visual studio code": true, "visual studio code - insiders": true, "vscodium": true, "code": true, "cursor": true, "windsurf": true, "devin": true, "zed": true, "antigravity": true, "antigravity ide": true, "kiro": true, "trae": true,
	"xcode": true, "nova": true, "sublime text": true, "goland": true, "intellij idea": true, "intellij idea ce": true, "pycharm": true, "pycharm ce": true, "webstorm": true, "phpstorm": true, "rubymine": true, "clion": true, "rider": true, "rustrover": true, "android studio": true, "fleet": true, "datagrip": true,
	"finder": true, "raycast": true, "alfred": true, "emacs": true, "claude": true, "ocluso": true, "login": true}

var toolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,62}$`)

// yours says why a program can't be marked as an AI tool, or "".
func yours(program string) string {
	switch low := strings.ToLower(program); {
	case !toolName.MatchString(program) || strings.HasSuffix(program, " "):
		return fmt.Sprintf("%q is not a program's name. Give it as ocluso shows it in a trace, without its folder", program)
	case typedIn[low], sessions[low]:
		return program + " is where you type yourself, so everything you do there would count as an AI tool's. Name the tool that runs in it"
	case shellRe.MatchString(low), scriptRe.MatchString(low), interpreter(low):
		return program + " runs whatever it is given, also for you. Name the tool itself, or its script"
	}
	if _, build := tools[strings.Fields(program)[0]]; build { // also "npm install", as a trace says it
		return program + " is used by you as well as by AI tools"
	}
	return ""
}

// agentID makes the name an agent has in the log and in rules.
func agentID(name string) string {
	id := strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(id) > 40 {
		id = strings.Trim(id[:40], "-")
	}
	if n, ok := agent.Canonical(id); ok {
		return n
	}
	return id
}

type agentView struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Programs []string `json:"programs,omitempty"` // that you added
	Uses     int      `json:"uses"`               // of a key, in the last 30 days
	Last     string   `json:"last,omitempty"`
}

// cmdAgents lists the AI tools ocluso has seen or was told about.
func (a *App) cmdAgents(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"name", "", kString}}, false)
	if err != nil {
		return err
	}
	usage := usagef("usage: ocluso agents [--json] | agents add PROGRAM [--name NAME] | agents remove PROGRAM")
	if len(p.pos) == 0 && !p.has("name") {
		return a.listAgents(p.has("json"))
	}
	if len(p.pos) != 2 || p.has("json") {
		return usage
	}
	program := p.pos[1]
	switch p.pos[0] {
	case "add":
		if err := a.refuseAgent("naming an AI tool"); err != nil {
			return err
		}
		return a.addAgent(program, p.str("name"))
	case "remove", "rm":
		if err := a.loosen("removing an AI tool"); err != nil {
			return err
		}
		s, err := readAgents()
		if err != nil {
			return err
		}
		name, ok := s.Programs[program]
		if !ok {
			return fmt.Errorf("%s is not one you added; see: ocluso agents", printable(program))
		}
		delete(s.Programs, program)
		if err := writeAgents(s); err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: program + " is no longer the AI tool " + name})
		a.printf("What %s starts counts as you again, unless it says it is an AI tool.\n", program)
		return nil
	}
	return usage
}

func (a *App) addAgent(program, name string) error {
	if strings.Contains(program, "/") {
		if app := agent.AppOf(program + "/Contents/"); strings.HasSuffix(program, ".app") && app != "" {
			program = app
		} else {
			program = filepath.Base(program)
		}
	}
	if why := yours(program); why != "" {
		return usagef("%s", why)
	}
	id := agentID(firstNonEmpty(name, program))
	if id == "" || id == "human" {
		return usagef("give it a name: ocluso agents add %s --name NAME", program)
	}
	s, err := readAgents()
	if err != nil {
		return err
	}
	s.Programs[program] = id
	if err := writeAgents(s); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: program + " is the AI tool " + id})
	a.printf("From now on, what %s starts is logged as %s, and your rules for AI agents hold for it. Older lines in the log stay as they are.\n", program, id)
	return nil
}

func (a *App) listAgents(asJSON bool) error {
	s, err := readAgents()
	if err != nil {
		return err
	}
	by, last := map[string]*agentView{}, map[string]time.Time{}
	get := func(name string) *agentView {
		if by[name] == nil {
			by[name] = &agentView{Name: name, Label: agent.Label(name)}
		}
		return by[name]
	}
	for _, program := range slices.Sorted(maps.Keys(s.Programs)) {
		v := get(s.Programs[program])
		v.Programs = append(v.Programs, program)
	}
	since := a.Now().Add(-30 * 24 * time.Hour)
	entries, err := audit.Read(audit.Filter{Since: since, Old: true})
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Event != "access" || e.Actor == "human" || e.Actor == "" {
			continue
		}
		get(e.Actor).Uses++
		if e.Time.After(last[e.Actor]) {
			last[e.Actor] = e.Time
			by[e.Actor].Last = e.Time.UTC().Format(time.RFC3339)
		}
	}
	out := []agentView{}
	for _, v := range by {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(x, y agentView) int {
		if x.Uses != y.Uses {
			return y.Uses - x.Uses
		}
		return strings.Compare(x.Name, y.Name)
	})
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"agents": out})
	}
	if len(out) == 0 {
		a.printf("No AI tool used a key in the last 30 days.\n")
	} else {
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintf(tw, "AI TOOL\tUSES, 30 DAYS\tADDED BY YOU\n")
		for _, v := range out {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", printable(v.Label), v.Uses, printable(strings.Join(v.Programs, ", ")))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	a.printf("\nMissing one? It counts as you until you name it: ocluso agents add PROGRAM\n")
	return nil
}

// buildTool are programs people and agents run others with, which are no AI
// tool themselves.
var buildTool = map[string]bool{"make": true, "gmake": true, "cmake": true, "ninja": true, "just": true, "task": true, "gradle": true, "mvn": true, "cargo": true, "go": true, "terraform": true, "tofu": true, "terragrunt": true,
	"ansible": true, "ansible-playbook": true, "helm": true, "kubectl": true, "gh": true, "aws": true, "gcloud": true, "pre-commit": true, "tmux": true, "watch": true, "fzf": true, "lazygit": true, "gh-dash": true, "act": true}

// starter is the program in a chain that may be an AI tool ocluso doesn't
// know, or "": the nearest one that isn't a shell, an interpreter, a build
// tool or a place where people type.
func starter(chain []string) string {
	for _, n := range chain {
		if yours(n) == "" && !buildTool[n] {
			return n
		}
	}
	return ""
}
