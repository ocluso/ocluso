package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/jsonkeep"
)

// An ocluso 0.3 that is still running, such as an MCP server an app started
// before the upgrade, drops every field it doesn't know when it saves
// tokens.json. So what 0.4 added is kept in a second file it never writes.
//
// Losing those details must not open anything up either: without them a
// Kubernetes login is an ordinary token, and a company gateway's key goes to
// the provider. Such entries name a store that 0.3 doesn't know, so it can't
// read their value at all.

// needs04 starts the Store of an entry that is nothing without its details.
const needs04 = "needs-ocluso-0.4:"

// Incomplete reports whether t's details are missing, so it can't be used.
func (t *Token) Incomplete() bool { return strings.HasPrefix(t.Store, needs04) }

// RealStore is where t's value is, details or not.
func (t *Token) RealStore() string {
	return strings.TrimPrefix(strings.TrimPrefix(t.Store, needs04), needs016)
}

// needs016 follows needs04 for a key that only makes keys for the hour, other
// than AWS's. Versions 0.10 to 0.15 know such keys only for AWS: they would
// hand out the key itself. To them it is in a store they don't know, so they
// can't read it.
const needs016 = "needs-ocluso-0.16:"

func extraPath(path string) string { return strings.TrimSuffix(path, ".json") + "-extra.json" }

// ExtraFile is the name of the second file, for people.
const ExtraFile = "tokens-extra.json"

type extraToken struct {
	CreatedAt time.Time       `json:"created_at"` // the entry it belongs to
	KeptIn    string          `json:"kept_in,omitempty"`
	BaseURL   string          `json:"base_url,omitempty"`
	CAFile    string          `json:"ca_file,omitempty"`
	CASum     string          `json:"ca_sum,omitempty"`
	Headers   []string        `json:"headers,omitempty"`
	Kube      json.RawMessage `json:"kube,omitempty"`
	KeyFile   json.RawMessage `json:"key_file,omitempty"`
	// Rules that 0.9 and older don't know: they would hand out the key itself.
	// Such an entry is incomplete to them, so they refuse it.
	Rules string `json:"rules,omitempty"`
	// Kept here, as versions before 0.13 drop what they don't know from
	// tokens.json. An entry they replace is another key, with another id.
	ID          string `json:"id,omitempty"`
	Version     int    `json:"version,omitempty"`
	RecordHosts bool   `json:"record_hosts,omitempty"`
	AskToPush   bool   `json:"ask_to_push,omitempty"`
	AskHosts    bool   `json:"ask_hosts,omitempty"`
}

// vital: without this the entry would be used for something else. Headers and
// certificates alone don't make a company gateway's key complete.
func (x *extraToken) vital() bool {
	return len(x.Kube) > 0 || len(x.KeyFile) > 0 || x.BaseURL != "" || x.Rules != ""
}

func (x *extraToken) empty() bool {
	return !x.vital() && x.KeptIn == "" && x.CAFile == "" && len(x.Headers) == 0 && x.ID == "" && x.Version == 0 && !x.RecordHosts && !x.AskToPush && !x.AskHosts
}

// kubeMark is an entry in tokens.json's "repos" that stands for no folder. 0.3
// keeps it, so even without the second file 0.4 knows that contexts were
// protected, and which of the extra shims are only there to watch over them.
const kubeMark = "ocluso:kube-protect"

// markKube returns the settings as tokens.json gets them. The shims are among
// the extra ones there, because 0.3 deletes those it doesn't know about.
func markKube(s Settings) Settings {
	if len(s.KubeProtected) > 0 || s.KubeLost {
		var mine []string
		all := append([]string{}, s.ExtraShims...)
		for _, c := range s.KubeShims {
			if !contains(all, c) {
				mine, all = append(mine, c), append(all, c)
			}
		}
		sort.Strings(all)
		repos := map[string]map[string]string{kubeMark: {"shims": strings.Join(mine, " ")}}
		for k, v := range s.Repos {
			repos[k] = v
		}
		s.ExtraShims, s.Repos = all, repos
	}
	s.KubeProtected, s.KubeShims, s.KubeClients, s.LogTo, s.Paused = nil, nil, nil, nil, nil
	return s
}

// unmarkKube undoes markKube.
func unmarkKube(s *Settings) (marked bool) {
	m, marked := s.Repos[kubeMark]
	if !marked {
		return false
	}
	if delete(s.Repos, kubeMark); len(s.Repos) == 0 {
		s.Repos = nil
	}
	s.KubeShims = strings.Fields(m["shims"])
	var own []string
	for _, c := range s.ExtraShims {
		if !contains(s.KubeShims, c) {
			own = append(own, c)
		}
	}
	s.ExtraShims = own
	return true
}

type extraSettings struct {
	KubeProtected []KubeCluster `json:"kube_protected,omitempty"`
	KubeShims     []string      `json:"kube_shims,omitempty"`
	KubeClients   []string      `json:"kube_clients,omitempty"`
	LogTo         *LogTo        `json:"log_to,omitempty"` // an old ocluso must not switch it off
	Paused        *Paused       `json:"paused,omitempty"` // nor resume agents
}

type extraFile struct {
	Version  int                        `json:"version"`
	Settings json.RawMessage            `json:"settings,omitempty"`
	Tokens   map[string]json.RawMessage `json:"tokens,omitempty"`

	rest jsonkeep.Rest
}

func (x *extraFile) bytes() json.RawMessage {
	b, _ := json.Marshal(x)
	return x.rest.Add(b)
}

// kept is what a File carries from one save to the next.
type kept struct {
	file, settings, extraSettings jsonkeep.Rest
	lost                          map[string]json.RawMessage // details whose entry is gone or was replaced
}

// Watch lets the CLI see tokens.json as it is read and saved, and hold it to
// ocluso's record of the settings that protect keys (internal/cli/record.go).
// Loaded may make what was read stricter.
var Watch struct {
	Loaded func(path string, f *File)
	Saved  func(path string, f *File)
}

// Load reads the metadata (a missing file is an empty store).
func Load(path string) (*File, error) {
	f, err := LoadAsIs(path)
	if err == nil && Watch.Loaded != nil {
		Watch.Loaded(path, f)
	}
	return f, err
}

// LoadAsIs is Load without Watch: what the files say.
func LoadAsIs(path string) (*File, error) {
	for try := 0; ; try++ {
		f, whole, err := load(path)
		if whole || err != nil || try == 4 {
			return f, err
		}
		time.Sleep(5 * time.Millisecond) // between another process's two files
	}
}

func load(path string) (f *File, whole bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		f, b = &File{Version: 1}, nil
	} else if err != nil {
		return nil, false, err
	} else {
		var raw struct {
			Settings json.RawMessage
			Tokens   []json.RawMessage
		}
		f = &File{}
		if err := errors.Join(json.Unmarshal(b, f), json.Unmarshal(b, &raw)); err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		f.kept.file, f.kept.settings = jsonkeep.Unknown(b, f), jsonkeep.Unknown(raw.Settings, f.Settings)
		for i, t := range f.Tokens {
			if t == nil {
				return nil, false, fmt.Errorf("%s: an entry is empty", path)
			}
			t.rest = jsonkeep.Unknown(raw.Tokens[i], t)
		}
		if f.Version == 0 {
			f.Version = 1
		}
	}
	marked := unmarkKube(&f.Settings)
	x, err := readExtra(path)
	if err != nil {
		return nil, false, err
	}
	whole = true
	if x == nil {
		f.Settings.KubeLost = marked && len(f.Settings.KubeProtected) == 0
		whole = !f.Settings.KubeLost
		for _, t := range f.Tokens {
			whole = whole && !t.Incomplete()
		}
		return f, whole, nil
	}
	var s extraSettings
	if len(x.Settings) > 0 {
		if err := json.Unmarshal(x.Settings, &s); err != nil {
			return nil, false, fmt.Errorf("%s: %w", extraPath(path), err)
		}
		f.kept.extraSettings = jsonkeep.Unknown(x.Settings, s)
	}
	if len(s.KubeProtected) > 0 || !marked {
		f.Settings.KubeShims = s.KubeShims
	}
	f.Settings.KubeProtected, f.Settings.KubeClients, f.Settings.LogTo, f.Settings.Paused = s.KubeProtected, s.KubeClients, s.LogTo, s.Paused
	f.Settings.KubeLost = marked && len(s.KubeProtected) == 0
	whole = !f.Settings.KubeLost // or the last one is being unprotected right now
	f.kept.lost = map[string]json.RawMessage{}
	for n, raw := range x.Tokens {
		f.kept.lost[n] = raw
	}
	for _, t := range f.Tokens {
		raw, ok := x.Tokens[t.Name]
		var e extraToken
		if ok {
			if err := json.Unmarshal(raw, &e); err != nil {
				return nil, false, fmt.Errorf("%s: %w", extraPath(path), err)
			}
		}
		// The two must fit: the same entry, and details that make it complete.
		// A tokens.json from before the details (a backup) gets them as well:
		// the other way round a company's key would go to the provider.
		same := ok && e.CreatedAt.Equal(t.CreatedAt)
		if same && t.ID == "" {
			t.ID, t.Version = e.ID, e.Version
		}
		if same && e.RecordHosts {
			t.RecordHosts = true // an older version may have dropped it from tokens.json
		}
		if same && e.AskHosts {
			t.AskHosts = true // the same: dropping it would let its commands reach a new host without a question
		}
		if same && e.AskToPush {
			t.AskToPush = true // the same: dropping it would let the key push without a question
		}
		fits := same && (e.vital() || !t.Incomplete())
		if !fits || t.From != "" || t.AWSProfile != "" {
			whole = whole && !t.Incomplete()
			continue
		}
		if len(e.Kube) > 0 {
			t.Kube = &KubeLogin{}
			if err := json.Unmarshal(e.Kube, t.Kube); err != nil {
				return nil, false, fmt.Errorf("%s: %w", extraPath(path), err)
			}
			t.Kube.rest = jsonkeep.Unknown(e.Kube, t.Kube)
		}
		if len(e.KeyFile) > 0 {
			t.KeyFile = &KeyFile{}
			if err := json.Unmarshal(e.KeyFile, t.KeyFile); err != nil {
				return nil, false, fmt.Errorf("%s: %w", extraPath(path), err)
			}
			t.KeyFile.rest = jsonkeep.Unknown(e.KeyFile, t.KeyFile)
		}
		t.Store = t.RealStore()
		t.KeptIn, t.BaseURL, t.CAFile, t.CASum, t.Headers = e.KeptIn, e.BaseURL, e.CAFile, e.CASum, e.Headers
		t.StandIn = t.StandIn || t.BaseURL != "" // it has no other use
		t.restExtra = jsonkeep.Unknown(raw, e)
		delete(f.kept.lost, t.Name)
	}
	return f, whole, nil
}

func readExtra(path string) (*extraFile, error) {
	p := extraPath(path)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var x extraFile
	if err == nil {
		err = json.Unmarshal(b, &x)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	x.rest = jsonkeep.Unknown(b, x)
	return &x, nil
}

// Save writes both files with 0600 permissions, each in one step. Details are
// written before the entry that needs them and removed after it, so a crash
// in between loses nothing.
func Save(path string, f *File) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	before, err := readExtra(path)
	if err != nil {
		return err
	}
	after := &extraFile{Version: 1, Tokens: map[string]json.RawMessage{}}
	if before != nil {
		after.rest = before.rest
	}
	enc := func(v any, rest jsonkeep.Rest) json.RawMessage {
		b, e := json.Marshal(v)
		err = errors.Join(err, e)
		return rest.Add(b)
	}
	main := *f
	main.Settings = markKube(f.Settings)
	tokens := []json.RawMessage{}
	for _, t := range f.Tokens {
		e := extraToken{CreatedAt: t.CreatedAt, KeptIn: t.KeptIn, BaseURL: t.BaseURL, CAFile: t.CAFile, CASum: t.CASum, Headers: t.Headers, ID: t.ID, Version: t.Version, RecordHosts: t.RecordHosts, AskToPush: t.AskToPush, AskHosts: t.AskHosts}
		if t.Kube != nil {
			e.Kube = enc(t.Kube, t.Kube.rest)
		}
		if t.KeyFile != nil {
			e.KeyFile = enc(t.KeyFile, t.KeyFile.rest)
		}
		if t.From == "" && t.AWSProfile == "" && (t.Login != "" || t.ShortLived) {
			e.Rules = "0.10"
		}
		if t.LockedOnly && e.Rules == "" { // an ocluso before 0.10 would give it to any agent
			e.Rules = "0.16"
		}
		newShort := t.ShortLived && t.Provider != "aws" && t.From == ""
		if newShort {
			e.Rules = "0.16"
		}
		c := *t
		c.KeptIn, c.BaseURL, c.CAFile, c.CASum, c.Headers, c.Kube, c.KeyFile, c.ID, c.Version = "", "", "", "", nil, nil, nil, "", 0
		if e.vital() {
			c.Store = needs04 + t.RealStore()
		}
		if newShort {
			c.Store = needs04 + needs016 + t.RealStore()
		}
		if !e.empty() || len(t.restExtra) > 0 {
			after.Tokens[t.Name] = enc(e, t.restExtra)
		}
		tokens = append(tokens, enc(&c, t.rest))
	}
	for n, raw := range f.kept.lost {
		if _, taken := after.Tokens[n]; taken {
			var e extraToken
			_ = json.Unmarshal(raw, &e)
			n += "@" + e.CreatedAt.UTC().Format(time.RFC3339)
		}
		after.Tokens[n] = raw
	}
	s := f.Settings
	after.Settings = enc(extraSettings{s.KubeProtected, s.KubeShims, s.KubeClients, s.LogTo, s.Paused}, f.kept.extraSettings)
	doc := enc(struct {
		Version  int               `json:"version"`
		Settings json.RawMessage   `json:"settings"`
		Tokens   []json.RawMessage `json:"tokens"`
	}{main.Version, enc(main.Settings, f.kept.settings), tokens}, f.kept.file)
	if err != nil {
		return err
	}
	needed := before != nil || len(after.Tokens) > 0 || len(after.Settings) > len("{}")
	dropped := false
	if needed {
		first := *after
		first.Tokens = map[string]json.RawMessage{}
		if before != nil {
			for n, raw := range before.Tokens {
				_, still := after.Tokens[n]
				dropped = dropped || !still
				first.Tokens[n] = raw
			}
		}
		for n, raw := range after.Tokens {
			first.Tokens[n] = raw
		}
		if before == nil || dropped || !sameExtra(before, &first) {
			if err := writeJSON(extraPath(path), first.bytes()); err != nil {
				return err
			}
		}
	}
	if err := writeJSON(path, doc); err != nil {
		return err
	}
	// What a killed process left behind.
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tokens-*.json"))
	for _, p := range old {
		if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) > time.Hour {
			os.Remove(p)
		}
	}
	if dropped {
		if err := writeJSON(extraPath(path), after.bytes()); err != nil {
			return err
		}
	}
	if Watch.Saved != nil {
		Watch.Saved(path, f)
	}
	return nil
}

// UnmarshalJSON and MarshalJSON keep the fields of a newer ocluso.
func (c *CustomCheck) UnmarshalJSON(b []byte) error {
	type plain CustomCheck
	if err := json.Unmarshal(b, (*plain)(c)); err != nil {
		return err
	}
	c.rest = jsonkeep.Unknown(b, c)
	return nil
}

func (c CustomCheck) MarshalJSON() ([]byte, error) {
	type plain CustomCheck
	b, err := json.Marshal(plain(c))
	return c.rest.Add(b), err
}

func sameExtra(a, b *extraFile) bool {
	var x, y bytes.Buffer // the one read from disk is indented
	return json.Compact(&x, a.bytes()) == nil && json.Compact(&y, b.bytes()) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tokens-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
