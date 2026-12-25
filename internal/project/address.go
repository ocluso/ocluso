package project

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ocluso/ocluso/internal/sources"
)

// A repository may say where a key is kept, by its address in a secret
// manager: op://Engineering/Stripe/test key. That is a request too. Nothing is
// read from there until the user approved the address, and then only through
// an entry in the user's own store.

const (
	maxAddress   = 300 // longer ones wrap until the part that matters is off the screen
	maxAddresses = 50
	maxNames     = 200
)

// IsAddress reports whether what a file refers to is an address, not a name.
func IsAddress(s string) bool { return strings.Contains(s, "://") }

// LooksLikeAddress reports whether s starts like an address ocluso knows.
func LooksLikeAddress(s string) bool {
	scheme, _, ok := strings.Cut(s, "://")
	src := sources.ByID(strings.ToLower(scheme))
	return ok && src != nil && !src.Fresh
}

// CheckAddress says why an address in a repository's file can't be used. The
// error never repeats the text.
func CheckAddress(s string) error {
	if len(s) > maxAddress {
		return errors.New("the address is too long")
	}
	if strings.Contains(s, "$") {
		return errors.New("the address has a variable in it ($...), which ocluso doesn't fill in; write it out")
	}
	if _, query, ok := strings.Cut(s, "?"); ok && strings.Contains(query, "account=") {
		return errors.New("leave out account=: which account to use is each person's own choice")
	}
	if strings.Contains(s, "  ") {
		return errors.New("the address has two spaces in a row")
	}
	src, err := sources.Parse(s)
	if err == nil && src.Fresh {
		return errors.New("a repository can't ask for that kind of key; add it yourself with ocluso add NAME --from")
	}
	return err
}

// BareAddress is the address without the account, which only a person's own
// entry has.
func BareAddress(s string) string {
	base, query, ok := strings.Cut(s, "?")
	if !ok {
		return s
	}
	var keep []string
	for _, kv := range strings.Split(query, "&") {
		if !strings.HasPrefix(kv, "account=") {
			keep = append(keep, kv)
		}
	}
	if len(keep) == 0 {
		return base
	}
	return base + "?" + strings.Join(keep, "&")
}

func (p *Project) checkFrom() error {
	if len(p.From) > maxAddresses {
		return fmt.Errorf("[from] has more than %d addresses", maxAddresses)
	}
	if len(p.Tokens)+len(p.Env) > maxNames {
		return fmt.Errorf("it asks for more than %d tokens", maxNames)
	}
	for n, addr := range p.From {
		if !nameRe.MatchString(n) {
			return errors.New("[from] has a key that is not a plain token name")
		}
		if UnsafeVar(strings.NewReplacer(".", "_", "-", "_").Replace(n)) {
			return fmt.Errorf("[from] may not fill %s: it controls how programs run", n)
		}
		if err := CheckAddress(addr); err != nil {
			return fmt.Errorf("[from] %s: %w", n, err)
		}
	}
	return nil
}
