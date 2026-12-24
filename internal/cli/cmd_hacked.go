package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// What a thief can do with a provider's key, worst first. Anything unknown
// counts as 3: between "spends your money" and "reads some of your data".
var harm = map[string]struct {
	rank int
	what string
}{
	"aws": {1, "your cloud account"}, "digitalocean": {1, "your servers"}, "cloudflare": {1, "your domains and sites"},
	"github": {1, "your code, and what it deploys"}, "gitlab": {1, "your code, and what it deploys"}, "npm": {1, "publish packages as you"},
	"terraform": {1, "your infrastructure"}, "pulumi": {1, "your infrastructure"}, "circleci": {1, "your builds and their secrets"}, "buildkite": {1, "your builds"},
	"stripe": {1, "payments"}, "supabase": {2, "your databases"}, "neon": {2, "your databases"}, "heroku": {2, "your apps"}, "vercel": {2, "your sites"},
	"netlify": {2, "your sites"}, "render": {2, "your apps"}, "slack": {2, "your messages"}, "sendgrid": {2, "send email as you"}, "resend": {2, "send email as you"},
	"openai": {4, "spend your credit"}, "anthropic": {4, "spend your credit"}, "gemini": {4, "spend your credit"}, "xai": {4, "spend your credit"},
	"groq": {4, "spend your credit"}, "mistral": {4, "spend your credit"}, "deepseek": {4, "spend your credit"}, "cohere": {4, "spend your credit"},
	"openrouter": {4, "spend your credit"}, "replicate": {4, "spend your credit"}, "elevenlabs": {4, "spend your credit"},
}

type hackedItem struct {
	Name     string     `json:"name"`
	Provider string     `json:"provider,omitempty"`
	Risk     string     `json:"risk"`
	Rank     int        `json:"rank"` // 1 is the most urgent
	Page     string     `json:"page,omitempty"`
	UsedIn   string     `json:"used_in,omitempty"`
	Copies   string     `json:"copies,omitempty"` // places outside this machine
	From     string     `json:"from,omitempty"`
	Added    time.Time  `json:"added_at"`
	Other    string     `json:"other_half,omitempty"` // of an AWS key: the two are cancelled together
	Cancel   string     `json:"cancel,omitempty"`     // what `--cancel` would do; "" = only by hand
	Used     int        `json:"used"`                 // how often ocluso gave it to a command since then
	Locked   bool       `json:"touch_id,omitempty"`
	Off      *time.Time `json:"cancelled_at,omitempty"`
	Rejected bool       `json:"rejected,omitempty"` // it worked before, and its provider surely rejects it now
	Done     *time.Time `json:"replaced_at,omitempty"`
	Renewed  *time.Time `json:"renewed_at,omitempty"` // replaced at any time
	Stamp    string     `json:"stamp"`                // changes with the value: what the user saw is what gets cancelled
}

// stampOf changes whenever t gets another value that ocluso knows of.
func stampOf(t *store.Token) string {
	at := ""
	if t.RotatedAt != nil {
		at = t.RotatedAt.UTC().String()
	}
	s := sha256.Sum256([]byte(t.CreatedAt.UTC().String() + "|" + at + "|" + t.LastPrint + "|" + t.From))
	return hex.EncodeToString(s[:6])
}

// cmdHacked is the list for the worst day: every key, the most dangerous
// first, where to cancel it and what is done already. It only reads, unless
// --cancel is given.
func (a *App) cmdHacked(in []string) error {
	if err := a.refuseAgent("the list of what to replace"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"since", "", kString}, {"cancel", "", kBool}, {"stamp", "", kMulti}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if !p.has("cancel") && (len(p.pos) > 0 || p.has("dry-run") || p.has("yes")) || p.has("cancel") && p.has("json") && !p.has("yes") {
		return usagef("usage: ocluso hacked [--since 2d] [--json], or: ocluso hacked --cancel [NAME...] [--dry-run] [--yes]")
	}
	since, again := a.Now().Add(-24*time.Hour), ""
	if s := p.str("since"); s != "" {
		again = " --since " + s
		d, err := parseSince(s)
		if err != nil {
			return usagef("%v", err)
		}
		since = a.Now().Add(-d)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	used := map[string]int{}
	_ = audit.Each(func(e audit.Entry) {
		if (e.Event == "access" || e.Event == "copy") && !e.Time.Before(since) {
			for _, n := range e.Tokens {
				used[n]++
			}
		}
	})
	items := []hackedItem{}
	for _, t := range f.Tokens {
		items = append(items, a.hackedItem(f, t, since, used[t.Name]))
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Rank < items[j].Rank })
	if p.has("cancel") {
		return a.cancelKeys(f, items, since, p)
	}
	ai := aiSessions()
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"since": since.UTC(), "keys": items, "ai_tools": ai})
	}
	if len(items) == 0 {
		a.printf("Ocluso has no keys, so it can't say what to replace. Keys lying around in files: ocluso report\n")
		a.printAISessions(ai)
		return nil
	}
	var open, done []hackedItem
	self := 0
	for _, it := range items {
		if it.Done == nil && it.Off == nil && it.Cancel != "" && !it.Locked {
			self++
		}
		if it.Done != nil {
			done = append(done, it)
		} else {
			open = append(open, it)
		}
	}
	if len(open) == 0 {
		a.printf("All %s replaced since %s.\n", plural(len(done), "key"), since.Local().Format("2 Jan 15:04"))
	} else {
		a.printf("Is this computer clean? If you aren't sure, save or photograph this list and cancel the keys from\n"+
			"another device. A new key that is made or pasted here could be stolen too.\n\n%s to replace, the most dangerous first. %d done since %s.\n", plural(len(open), "key"), len(done), since.Local().Format("2 Jan 15:04"))
		if self > 0 {
			a.printf("\nOcluso can cancel %d of them right now. That is safe from here, even if the computer isn't clean:\n  ocluso hacked --cancel%s\n", self, again)
		}
	}
	for i, it := range open {
		a.printf("\n%2d. %s: %s\n", i+1, it.Name, it.Risk)
		switch {
		case it.Off != nil:
			a.printf("    Cancelled %s. It still needs a new one", it.Off.Local().Format("2 Jan 15:04"))
			if it.Page != "" {
				a.printf(": %s", it.Page)
			}
			a.printf("\n")
		case it.Page != "":
			a.printf("    Cancel it and make a new one: %s\n", it.Page)
		case it.From != "":
			a.printf("    Replace it where it is kept: %s\n", printable(it.From))
		default:
			a.printf("    Cancel it at the service it is for, and make a new one.\n")
		}
		if it.Locked && it.Used == 0 {
			a.printf("    Behind Touch ID and not used since then, so it was the hardest to steal.\n")
		} else if it.Used > 0 {
			a.printf("    Given to a command %s since then. See: ocluso log %s\n", times(it.Used), it.Name)
		}
		if it.UsedIn != "" {
			a.printf("    Used in %s\n", it.UsedIn)
		}
		if it.Copies != "" {
			a.printf("    Copies in %s\n", it.Copies)
		}
		if it.Provider != "aws-profile" {
			a.printf("    Once this computer is clean: ocluso rotate %s --check\n", it.Name)
		}
	}
	if len(open) > 0 {
		a.printf("\nCancel the old key, don't only add a new one: a stolen key works until it is cancelled.\n" +
			"Also sign out everywhere (GitHub, Google, your cloud) and replace SSH keys and passwords: ocluso doesn't hold those.\n" +
			"Keys that lie in plain text were the easiest to take: ocluso report\n" +
			"What used your keys lately: ocluso log --since 7d\n")
	}
	a.printAISessions(ai)
	for i, it := range done {
		if i == 0 {
			a.printf("\nReplaced (if the break-in was later than this, replace it again):\n")
		}
		a.printf("  %-28s %s\n", it.Name, it.Done.Local().Format("2 Jan 15:04"))
	}
	return nil
}

func (a *App) hackedItem(f *store.File, t *store.Token, since time.Time, used int) hackedItem {
	it := hackedItem{Name: t.Name, Provider: t.Provider, Rank: 3, Risk: "whatever this key opens", UsedIn: a.usedIn(f, t.Name), Copies: copiesOf(t), From: t.From,
		Cancel: checks.Cancels(t), Used: used, Locked: isTouch(t) || isTouch(awsOther(f, t)), Added: t.CreatedAt, Off: t.CancelledAt, Renewed: t.RotatedAt, Stamp: stampOf(t)}
	if o := awsOther(f, t); o != nil {
		it.Other = o.Name
	}
	if fresh(t) {
		it.Cancel = "" // each command gets another one, which ends by itself
	}
	if h, ok := harm[t.Provider]; ok {
		it.Rank, it.Risk = h.rank, h.what
	}
	for _, x := range checks.All() {
		if x.Name == t.Provider && t.APIURL == "" {
			it.Page = x.Page
		}
	}
	if t.AWSProfile != "" {
		it.Provider, it.Rank, it.Risk, it.Page = "aws-profile", 1, "your cloud account", ""
		it.Risk += fmt.Sprintf(" (profile %s: end its sessions in AWS IAM Identity Center)", printable(t.AWSProfile))
	}
	if c := t.LastCheck; c != nil {
		for _, s := range c.Scopes {
			if strings.Contains(s, "admin") || strings.Contains(s, "delete") || s == "api" || strings.HasPrefix(s, "write") {
				it.Rank, it.Risk = 0, it.Risk+", with "+printable(s)+" rights"
				break
			}
		}
		it.Rejected = c.Stopped
		if c.Stopped && it.Off == nil {
			it.Rank = 5
			it.Risk += " (its provider rejects it now)"
		}
	}
	if it.Off != nil {
		it.Rank = 5
	}
	if t.RotatedAt != nil && t.RotatedAt.After(since) {
		it.Done = t.RotatedAt
	}
	return it
}
