package agent

import (
	"regexp"
	"slices"
	"strings"
)

// cmdPos can't tell a new line in a script from one in a commit message. The
// keychain rules are therefore also tried at each place where the shell would
// start a command: commandStarts finds those, outside quoted text, comments
// and here-documents, and cmdPrefix skips what may come before the command.

// startMark stands before each place where a command may start. With the marks
// in the text one search finds a rule's match, in time that grows with the
// length of the text. Trying the rule at every start took its square.
const startMark = "\x00"

// cmdPrefix matches assignments, keywords and programs that run another one.
const cmdPrefix = startMark + `\s*(?:(?:` +
	`\w+\+?=(?:"[^"]*"|'[^']*'|\$\([^()]*\)|[^\s"'|;&()])*` +
	`|!|\{|if|then|elif|else|while|until|do` +
	`|(?:\S*/)?(?:command|builtin|exec|sudo|env|nohup|time|xargs)(?:\s+-\S+(?:\s+[^\s|;&-]\S*)?)*` +
	`|(?:\S*/)?(?:ocluso|op)\s(?:[^|;&\n]*\s)?--` +
	`)\s+)*(?:[^\s|;&"'=]*/)?`

// The keychain commands. The shell functions in internal/setup/templates.go
// refuse them too, and log it with these rules' names (`ocluso _refused`);
// keep them together.
const (
	keychainRead = `security\s+[^|;&\n]*\b(find-generic-password|find-internet-password)\b[^|;&\n]*(\s-[a-zA-Z]*[wg][a-zA-Z]*\b|ocluso)`
	keychainDump = `security\s+(?:-[hlqv]+\s+)*(-i|dump-keychain|export|find-key|unlock-keychain)\b`
	secretTool   = `secret-tool\s+(lookup|search)\b`
	keyringGet   = `keyring\s+get\b`
)

var (
	startRules = map[string]*regexp.Regexp{
		"keychain-cli":  regexp.MustCompile(cmdPrefix + keychainRead),
		"keychain-dump": regexp.MustCompile(cmdPrefix + keychainDump),
		"secret-tool":   regexp.MustCompile(cmdPrefix + secretTool),
		"keyring-lib":   regexp.MustCompile(cmdPrefix + keyringGet),
	}
	startWords = regexp.MustCompile(`security|secret-tool|keyring`)
)

// markStarts returns s, whose starts are given, with a startMark before each.
func markStarts(s string, starts []int) string {
	slices.Sort(starts)
	var b strings.Builder
	b.Grow(len(s) + len(starts))
	from := 0
	for _, i := range slices.Compact(starts) {
		b.WriteString(s[from:i] + startMark)
		from = i
	}
	b.WriteString(s[from:])
	return b.String()
}

// startMatch says whether a rule matches where a command starts.
func startMatch(id, marked string) bool {
	re := startRules[id]
	return re != nil && marked != "" && re.MatchString(marked)
}

var (
	// shellText ends where the next quoted word is itself a script.
	shellText = regexp.MustCompile(`(?:(?:^|[\s/])(?:ba|z|da|k)?sh\s(?:[^|;&\n]*\s)?-[a-zA-Z]*c|(?:^|\s)eval)\s+\$?$`)
	// shellReads matches a line whose here-document is a script.
	shellReads = regexp.MustCompile(`(?:^|[\s;|&(/])(?:ba|z|da|k)?sh(?:[\s;|&)<]|$)`)
	hereDoc    = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([^\s;|&<>()'"\\]+))`)
)

// commandStarts returns the offsets in s where a command may start. It knows
// enough shell for that and no more; when in doubt, text counts as a command.
func commandStarts(s string) []int {
	p := &startScan{s: s}
	p.code(0, len(s), 0)
	return p.starts
}

type startScan struct {
	s      string
	starts []int
	skip   bool                // only looking for the end of some text
	lines  [2]map[string][]int // where each line starts, by its text; [1] without leading tabs
}

// code reads commands from i up to the closing character, or to end, and
// returns the offset after it.
func (p *startScan) code(i, end int, closing byte) int {
	from := i // where the current command starts
	start := func(at int) { from = at; p.starts = append(p.starts, at) }
	start(i)
	type doc struct {
		delim      string
		tabs, data bool
		line       int
	}
	var docs []doc
	// A script in quotes. Only the last part of a long command is looked at.
	script := func(i int) bool { return !p.skip && shellText.MatchString(p.s[max(from, i-200):i]) }
	for i < end {
		c := p.s[i]
		if c == closing && closing != 0 {
			return i + 1
		}
		switch c {
		case '\\':
			i += 2
		case '\'':
			ansi := i > from && p.s[i-1] == '$'
			j := i + 1
			for j < end && p.s[j] != '\'' {
				if ansi && p.s[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j, end)
			if script(i) {
				p.code(i+1, j, 0)
			}
			i = j + 1
		case '"':
			if !script(i) {
				i = p.text(i+1, end, '"')
				continue
			}
			kept := len(p.starts)
			p.skip = true
			j := p.text(i+1, end, '"')
			p.skip, p.starts = false, p.starts[:kept]
			p.code(i+1, max(i+1, j-1), 0)
			i = j
		case '$':
			i++
			if i < end && p.s[i] == '{' {
				i++
			}
		case '#':
			i++
			if i-1 == from || strings.IndexByte(" \t\n;|&(", p.s[i-2]) >= 0 {
				for i < end && p.s[i] != '\n' {
					i++
				}
			}
		case '(':
			i = p.code(i+1, end, ')')
		case '`':
			i = p.code(i+1, end, '`')
		case '<':
			m := hereDoc.FindStringSubmatch(p.s[i:end])
			if strings.HasPrefix(p.s[i:end], "<<<") || m == nil {
				i++
				for i < end && p.s[i] == '<' {
					i++
				}
				continue
			}
			docs = append(docs, doc{m[2] + m[3] + m[4], m[1] != "", m[4] == "" || strings.Contains(m[0], `\`), from})
			i += len(m[0])
		case '\n':
			line := i
			i++
			for _, d := range docs {
				body, next := p.hereBody(i, end, d.delim, d.tabs)
				switch {
				case next < 0 || len(docs) > 50 || shellReads.MatchString(p.s[d.line:line]): // commands: read on
					continue
				case !d.data:
					p.text(i, body, 0)
				}
				i = next
			}
			docs = nil
			start(i)
		case ';', '|', '&', ')', '{':
			i++
			start(i)
		default:
			i++
		}
	}
	return end
}

// text skips text that the shell expands, up to the closing character, and
// reads the commands in $( ) and backticks.
func (p *startScan) text(i, end int, closing byte) int {
	for i < end {
		switch c := p.s[i]; {
		case c == closing && closing != 0:
			i++
			end = i
		case c == '\\':
			i += 2
		case c == '$' && i+1 < end && p.s[i+1] == '(':
			i = p.code(i+2, end, ')')
		case c == '`':
			i = p.code(i+1, end, '`')
		default:
			i++
		}
	}
	return min(i, end)
}

// hereBody returns where the text of a here-document that starts at i ends and
// where the line after its closing word starts, or -1 without a closing word.
func (p *startScan) hereBody(i, end int, delim string, tabs bool) (body, next int) {
	k, trim := 0, ""
	if tabs {
		k, trim = 1, "\t"
	}
	if p.lines[k] == nil {
		p.lines[k] = map[string][]int{}
		at := 0
		for line := range strings.SplitSeq(p.s, "\n") {
			word := strings.TrimLeft(line, trim)
			p.lines[k][word] = append(p.lines[k][word], at)
			at += len(line) + 1
		}
	}
	at := p.lines[k][delim]
	if n, _ := slices.BinarySearch(at, i); n < len(at) {
		after := at[n] + len(delim)
		for tabs && p.s[after-len(delim):after] != delim {
			after++
		}
		if after <= end {
			return at[n], min(after+1, end)
		}
	}
	// Text in quotes may end in the middle of a line.
	if last := strings.LastIndexByte(p.s[:end], '\n') + 1; last >= i && last < end && strings.TrimLeft(p.s[last:end], trim) == delim {
		return last, end
	}
	return 0, -1
}
