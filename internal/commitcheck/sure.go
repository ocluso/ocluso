package commitcheck

import "sync"

// A key that is found is sure or only possible. It is sure when its value says
// so: it is the value of a stored key, it has a provider's format, or it is a
// private key. It is possible when only what is around it says so: the name of
// its variable, or where it stands in a command. Only sure keys are counted,
// alerted about and stop a commit; possible ones are listed apart, with why.

// Why a key is only possible.
const (
	ByName    = "random, no known format"
	InCommand = "password in a command"
	InAddress = "password in an address"
)

var formats = sync.OnceValue(func() *Finder { return NewFinder(nil) })

// Format returns what value looks like if it has a known format, and "" if it
// has none. name is the variable or setting that holds it: some formats, such
// as an AWS secret key's, need it.
func Format(name, value string) string {
	if value == "" {
		return ""
	}
	line := []byte(name + "=" + value)
	for _, s := range formats().Spans(line) {
		if s.Token == "" && s.End > len(name)+1 {
			return s.Kind
		}
	}
	return ""
}

// Possible says why a key found under name is only a possible one: why,
// unless its value has a known format. "" means it is sure.
func Possible(name, value, why string) string {
	if Format(name, value) != "" {
		return ""
	}
	return why
}
