package decoy

import (
	"errors"
	"time"
)

// A decoy in the keychain sits next to the keys ocluso keeps there, under the same
// service. ocluso never hands it out and nothing asks for it by name, so whoever has
// its value went through the keychain itself: `security dump-keychain -d`, or a
// program that reads every item it finds. ocluso can't see that read; it sees the
// value when it turns up in a command, a request, a commit or some output.

// Keys is the keychain, with ocluso's own service.
type Keys interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// ErrNoKey is what Keys.Get returns, possibly wrapped, for a name that isn't there.
var ErrNoKey = errors.New("not in the keychain")

// itemNames are what the decoys are called: old keys that someone forgot.
var itemNames = map[string]string{"stripe": "STRIPE_LIVE_KEY_OLD", "github": "GITHUB_ADMIN_TOKEN_OLD",
	"openai": "OPENAI_PROD_KEY_OLD", "anthropic": "ANTHROPIC_PROD_KEY_OLD"}

// ItemPrefix starts the File of a decoy in the keychain, which has no file.
const ItemPrefix = "keychain item "

func planKeychain(o Options) []Step {
	if o.Keys == nil {
		return []Step{{Place: "keychain", Skip: "this machine's keychain can't be used here"}}
	}
	for _, p := range o.Have {
		if p.Place == "keychain" {
			return []Step{{Place: "keychain", File: p.File, Skip: "has decoys already"}}
		}
	}
	var out []Step
	for _, kind := range []string{"stripe", pick(o, "github", "openai", "anthropic")} {
		name := itemNames[kind]
		s := Step{Place: "keychain", File: ItemPrefix + name}
		_, err := o.Keys.Get(name)
		switch {
		case err == nil || o.Taken != nil && o.Taken(name):
			s.Skip = "there is a key of that name already"
		case !errors.Is(err, ErrNoKey):
			s.Skip = "the keychain can't be read: " + err.Error()
		default:
			vs := gen(o, kind)
			if len(vs) != 1 {
				continue
			}
			vs[0].Name = name
			s.item, s.keys, s.values, s.text, s.Shown = name, o.Keys, vs, vs[0].Value, name+" = "+cut(vs[0].Value)+"\n"
		}
		out = append(out, s)
	}
	return out
}

func applyKeychain(s Step, now time.Time) (Placement, error) {
	if _, err := s.keys.Get(s.item); !errors.Is(err, ErrNoKey) {
		return Placement{}, errors.New("a key of that name appeared meanwhile; nothing was written")
	}
	if err := s.keys.Set(s.item, s.text); err != nil {
		return Placement{}, err
	}
	return Placement{ID: newID(), Place: s.Place, File: s.File, Item: s.item, At: now.UTC(), Prints: []Print{PrintOf(s.values[0])}}, nil
}

// itemState reads the item: a key the user stored under its name since is theirs.
func itemState(p Placement, k Keys) (string, error) {
	if k == nil {
		return "", errors.New("the keychain can't be opened")
	}
	v, err := k.Get(p.Item)
	switch {
	case errors.Is(err, ErrNoKey):
		return Gone, nil
	case err != nil:
		return "", err
	case len(p.Prints) != 1 || Sum(v) != p.Prints[0].Sum:
		return Changed, nil
	}
	return There, nil
}

func removeItem(p Placement, k Keys) (string, error) {
	st, err := itemState(p, k)
	if err != nil || st != There {
		return st, err
	}
	return Removed, k.Delete(p.Item)
}
