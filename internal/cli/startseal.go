package cli

import (
	"runtime"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/standin"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// startSeal says, for one key of `start --dry-run --json`, whether the app may
// offer it Sealed from the start: everything it is for goes through the key
// holder, so nothing breaks. It says nothing about the holder being on.
type startSeal struct {
	Can bool `json:"can"`
	// Hosts to allow, and the header the key goes in if it isn't
	// Authorization: what `holder move` takes as --host and --header. There
	// whenever ocluso knows them, also when Can is false.
	Hosts  []string `json:"hosts,omitempty"`
	Header string   `json:"header,omitempty"`
	// Raw: those of its tools that need the key itself.
	Raw []string `json:"raw,omitempty"`
	Why string   `json:"why,omitempty"` // why not, in words
}

// githubHosts are where a key for github.com goes: gh, git and uploads.
var githubHosts = []string{"api.github.com", "uploads.github.com", "github.com"}

// usualHosts are where a provider's key goes with the tools a gateway can
// serve (gatewayPlan), and in which header. No hosts: no gateway serves it.
func usualHosts(provider string) (hosts []string, header string) {
	switch provider {
	case "github":
		return append([]string{}, githubHosts...), ""
	case "gitlab": // git; glab needs the key itself
		return []string{"gitlab.com"}, ""
	}
	if p := standin.Find(provider); p != nil {
		if header = p.KeyHeader(); header == "Authorization" {
			header = ""
		}
		return []string{p.Address().Host}, header
	}
	return nil, ""
}

// startSeals answers for each key that can move; nil for the others, and
// everywhere but on a Mac: the holder lives in the Mac app.
func startSeals(f *store.File, ks []*startKey, env *convertPlan, move []startMCP) map[*startKey]*startSeal {
	if runtime.GOOS != "darwin" && testHolderSocket() == "" {
		return nil
	}
	// The same key can be on several lines, each with its own programs.
	cmds := map[string][]string{}
	for _, k := range ks {
		for _, c := range k.commands {
			if !contains(cmds[k.Name], c) {
				cmds[k.Name] = append(cmds[k.Name], c)
			}
		}
	}
	out := map[*startKey]*startSeal{}
	for _, k := range ks {
		if k.skip != "" && k.skip != unlinked {
			continue
		}
		out[k] = sealOf(f, k, cmds[k.Name], env, move)
	}
	return out
}

func sealOf(f *store.File, k *startKey, cmds []string, env *convertPlan, move []startMCP) *startSeal {
	t := &store.Token{Name: k.Name, Env: []string{k.Name}}
	if x := f.Get(k.token); x != nil {
		c := *x
		t = &c
	}
	if t.Provider == "" {
		t.Provider = checks.Detect(k.Value, k.Name)
	}
	if why := sealProblem(t); why != "" {
		return &startSeal{Why: why}
	}
	if t.APIURL != "" || t.BaseURL != "" {
		return &startSeal{Why: "it has its own API address, which you have to allow yourself"}
	}
	s := &startSeal{}
	s.Hosts, s.Header = usualHosts(t.Provider)
	for _, c := range cmds {
		if len(gatewayPlan(t, c, broker.Held{Hosts: s.Hosts})) == 0 {
			s.Raw = append(s.Raw, c)
		}
	}
	switch server := usedByMCP(f, k, move); {
	case len(s.Raw) == 1:
		s.Why = s.Raw[0] + " needs the key itself"
	case len(s.Raw) > 1:
		s.Why = strings.Join(s.Raw, ", ") + " need the key itself"
	case server != "":
		s.Why = server + " needs the key itself"
	case usedByEnv(k, env):
		s.Why = "this folder's .env uses it, and what reads that needs the key itself"
	case len(s.Hosts) == 0:
		s.Why = "ocluso doesn't know where it is sent"
	case len(cmds) == 0 && standin.Find(t.Provider) == nil:
		s.Why = "ocluso doesn't know which programs use it"
	default:
		s.Can = true
	}
	return s
}

// usedByMCP says which server gets k, now or after start moved its keys.
func usedByMCP(f *store.File, k *startKey, move []startMCP) string {
	if k.token != "" {
		for _, l := range f.Settings.MCP {
			if contains(placeholders(l), k.token) {
				return "an MCP server"
			}
		}
	}
	for _, m := range move {
		for _, x := range m.srv.Keys {
			if x.Value == k.Value {
				return "the MCP server " + printable(m.srv.Name)
			}
		}
	}
	return ""
}

func usedByEnv(k *startKey, env *convertPlan) bool {
	if env == nil {
		return false
	}
	for _, cf := range env.Files {
		for _, c := range cf.Changes {
			if c.value != "" && c.value == k.Value || c.Token != "" && c.Token == k.token {
				return true
			}
		}
	}
	return false
}
