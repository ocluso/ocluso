package keyformat

import (
	"math"
	"strings"
	"testing"
)

// body is made up, with the variety of a generated key.
const body = "Q7xk2Lm9Pz4Rt8Vw1Ny6Bc3Hd5Jf0GsW" // 32

func prepared(t *testing.T, list ...Format) []Format {
	t.Helper()
	for i := range list {
		if list[i].Source == "" {
			list[i].Source, list[i].From = Yours, "rules.toml"
		}
	}
	return Prepare(list)
}

func TestLiteralPrefix(t *testing.T) {
	for _, c := range []struct {
		re, want string
		fold     bool
	}{
		{`acme_[A-Za-z0-9]{32}`, "acme_", false},
		{`\bacme_dep_[0-9a-f]{40}\b`, "acme_dep_", false},
		{`^(acme_[a-z]{3})`, "acme_", false},
		{`(?i)AcMe-[a-z0-9]{20}`, "acme-", true},
		{`(?:acme_live|acme_test)_[a-z]{20}`, "acme_", false}, // Go keeps the common start
		{`ac(?i)me_[a-z]{20}`, "ac", false},
		{`[a-z0-9]{32}`, "", false},
		{`(?:acme|beta)_[a-z]{20}`, "", false},
		{`.*acme_[a-z]{20}`, "", false},
	} {
		got, fold := literalPrefix(c.re)
		if got != c.want || fold != c.fold {
			t.Errorf("%s: %q %v, want %q %v", c.re, got, fold, c.want, c.fold)
		}
	}
}

func TestProblems(t *testing.T) {
	for _, c := range []struct {
		f    Format
		want string
	}{
		{Format{Regex: `acme_[a-z]{20}`}, "no id"},
		{Format{ID: "x"}, "no regex"},
		{Format{ID: "x", Regex: `acme_[a-z{20}`}, "can't be used: missing closing ]"},
		{Format{ID: "x", Regex: `(?<=acme)[a-z]{20}`}, "can't be used"},
		{Format{ID: "x", Regex: `[A-Za-z0-9]{32}`}, "doesn't start with fixed text"},
		{Format{ID: "x", Regex: `ab[A-Za-z0-9]{32}`}, "doesn't start with fixed text"},
		{Format{ID: "x", Regex: `[A-Za-z0-9]{32}`, Prefix: "ab"}, `prefix "ab" is too short`},
		{Format{ID: "x", Regex: `acme_[a-z]{20}`, SecretGroup: 1}, "has 0 group"},
		{Format{ID: "x", Regex: `(acme_)?`}, "matches empty text"},
		{Format{ID: "x", Regex: `acme_[a-z]{20}`, Entropy: 9}, "from 0 to 8"},
		{Format{ID: "x", Regex: `acme_[a-z]{20}`, Keywords: []string{" "}}, "keyword is empty"},
		{Format{ID: "x", Regex: `acme_[a-z]{20}`, Description: "A", Name: "B"}, "give one"},
	} {
		got := prepared(t, c.f)[0]
		if !strings.Contains(got.Problem, c.want) || got.Usable() {
			t.Errorf("%+v: %q, want %q", c.f, got.Problem, c.want)
		}
	}
	ok := prepared(t, Format{ID: "x", Regex: `[A-Za-z0-9]{32}`, Prefix: "acme"})[0]
	if !ok.Usable() {
		t.Errorf("a prefix of its own: %q", ok.Problem)
	}
}

func TestDuplicatesAndCompanyWins(t *testing.T) {
	re := `acme_[A-Za-z0-9]{32}`
	got := Prepare([]Format{
		{ID: "acme", Regex: re, Source: Yours, From: "rules.toml"},
		{ID: "acme", Regex: re, Source: Company, From: "policy.json"},
		{ID: "dup", Regex: re, Source: Yours, From: "rules.toml"},
		{ID: "dup", Regex: re, Source: Yours, From: "rules.toml"},
		{ID: "dup", Regex: re, Source: Yours, From: "rules.toml as applied"},
	})
	if !strings.Contains(got[0].Problem, "theirs counts") || !got[1].Usable() {
		t.Errorf("the company's must win: %q / %q", got[0].Problem, got[1].Problem)
	}
	if !got[2].Usable() || !strings.Contains(got[3].Problem, "used twice") || !got[4].Usable() {
		t.Errorf("duplicates: %q %q %q", got[2].Problem, got[3].Problem, got[4].Problem)
	}
}

func TestFind(t *testing.T) {
	key := "acme_" + body
	one := func(f Format, line string) []string {
		t.Helper()
		p := prepared(t, f)[0]
		if !p.Usable() {
			t.Fatalf("%+v: %s", f, p.Problem)
		}
		var out []string
		for _, s := range p.Find([]byte(line)) {
			out = append(out, line[s.Start:s.End])
		}
		return out
	}
	plain := Format{ID: "acme", Regex: `acme_[A-Za-z0-9]{32}`}
	if got := one(plain, "token: "+key+" and "+key); len(got) != 2 || got[0] != key {
		t.Errorf("plain: %q", got)
	}
	if got := one(plain, "acme_example0000000000000000000000"); len(got) != 0 {
		t.Errorf("a placeholder counts: %q", got)
	}
	if got := one(plain, "acme_aaaaaaaabbbbbbbbccccccccdddddddd"); len(got) != 0 {
		t.Errorf("little variety counts: %q", got)
	}
	// keywords, in any case
	kw := plain
	kw.Keywords = []string{"DEPLOY"}
	if len(one(kw, key)) != 0 || len(one(kw, "deploy="+key)) != 1 {
		t.Errorf("keywords are not checked")
	}
	// entropy: more than the minimum
	ent := plain
	ent.Entropy = Entropy(body) + 0.5
	if len(one(ent, key)) != 0 {
		t.Errorf("low entropy counts")
	}
	ent.Entropy = 3
	if len(one(ent, key)) != 1 {
		t.Errorf("high entropy doesn't count")
	}
	// secretGroup, and the first group by default
	grp := Format{ID: "g", Regex: `acme_(live|test)_([A-Za-z0-9]{32})`, SecretGroup: 2}
	if got := one(grp, "acme_live_"+body); len(got) != 1 || got[0] != body {
		t.Errorf("secretGroup: %q", got)
	}
	grp.SecretGroup = 0
	grp.Regex = `acme_live_([A-Za-z0-9]{32})`
	if got := one(grp, "x acme_live_"+body); len(got) != 1 || got[0] != body {
		t.Errorf("first group: %q", got)
	}
	// prefix with a regex that starts loosely: the match must hold it.
	gen := Format{ID: "gen", Regex: `[a-z_]{0,20}=\s*([A-Za-z0-9]{32})`, Prefix: "acme"}
	if got := one(gen, "acme_secret= "+body); len(got) != 1 || got[0] != body {
		t.Errorf("prefix: %q", got)
	}
	if got := one(gen, "other_secret= "+body); len(got) != 0 {
		t.Errorf("without the prefix: %q", got)
	}
	// in any case
	fold := Format{ID: "f", Regex: `(?i)acme_[a-z0-9]{32}`}
	if got := one(fold, "ACME_"+body); len(got) != 1 {
		t.Errorf("any case: %q", got)
	}
}

func TestEntropy(t *testing.T) {
	if Entropy("aaaa") != 0 || Entropy("abcd") != 2 || math.Abs(Entropy("aabb")-1) > 1e-9 {
		t.Errorf("entropy: %v %v %v", Entropy("aaaa"), Entropy("abcd"), Entropy("aabb"))
	}
}

func TestLoadOnce(t *testing.T) {
	calls := 0
	SetLoader(func() []Format {
		calls++
		return []Format{{ID: "acme", Description: "Acme deploy token", Regex: `acme_[A-Za-z0-9]{32}`, Source: Company, From: "policy.json"},
			{ID: "bad", Regex: `[a-z]{9}`, Source: Yours, From: "rules.toml"}}
	})
	t.Cleanup(func() { SetLoader(nil) })
	for i := 0; i < 3; i++ {
		if len(Extra()) != 1 || len(All()) != 2 {
			t.Fatalf("extra %d, all %d", len(Extra()), len(All()))
		}
	}
	if calls != 1 {
		t.Errorf("read %d times", calls)
	}
	s := "deploy with acme_" + body + " now"
	if got := Mask(s, "[REDACTED]"); got != "deploy with [REDACTED] now" {
		t.Errorf("mask: %q", got)
	}
	if f := In("acme_" + body); f == nil || f.Label() != "Acme deploy token" {
		t.Errorf("in: %+v", f)
	}
}
