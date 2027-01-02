package cli

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// --- looking at the arguments before a command runs ---------------------------

// preview finds what applies to every command. Arguments that belong to
// another program (`run -- gh --help`) are not touched.
func preview(c *command, in []string) (rest []string, help, plain bool, extra string) {
	if c.takes == "raw" {
		return in, false, false, ""
	}
	for i := 0; i < len(in); i++ {
		a := in[i]
		if a == "--" || c.nested && !strings.HasPrefix(a, "-") {
			return append(rest, in[i:]...), help, plain, extra
		}
		switch a {
		case "--help", "-h":
			help = true
			continue
		case "--no-color", "--no-colour":
			plain = true
			continue
		}
		rest = append(rest, a)
		if !strings.HasPrefix(a, "-") || a == "-" {
			if c.takes == "" && extra == "" {
				extra = a
			}
			continue
		}
		// The next word is this option's value, whatever it looks like.
		if o := c.option(strings.TrimLeft(a, "-")); o != nil && o.arg != "" && !strings.HasPrefix(o.arg, "[") && i+1 < len(in) {
			i++
			rest = append(rest, in[i])
		}
	}
	return rest, help, plain, extra
}

// --- help ----------------------------------------------------------------------

func (a *App) cmdHelp(in []string) error {
	p, err := parse(in, []spec{{"man", "", kBool}}, false)
	if err != nil {
		return err
	}
	switch {
	case p.has("man"):
		a.printf("%s", manPage())
	case len(p.pos) == 0:
		a.printf("%s", a.shortHelp())
	case p.pos[0] == "all":
		a.printf("%s", a.allHelp())
	case p.pos[0] == "exit-codes":
		a.printf("%s\n\n%s\n", a.paint(a.Stdout, bold, "Exit codes"), exitCodes)
	default:
		c := findCommand(p.pos[0])
		if c == nil || c.group == "" {
			return a.unknownCommand(p.pos[0], nil)
		}
		a.printf("%s", a.commandHelp(c))
	}
	return nil
}

func (a *App) shortHelp() string {
	var b strings.Builder
	b.WriteString("ocluso keeps your API keys out of files, chats and logs. New here? Type: ocluso\n\n")
	a.writeCommands(&b, func(c *command) bool { return c.main }, "")
	b.WriteString("\nocluso help COMMAND   options and examples\nocluso help all       every command\n")
	return b.String()
}

func (a *App) allHelp() string {
	var b strings.Builder
	b.WriteString("Usage: ocluso COMMAND [options]\n\n")
	a.writeCommands(&b, func(c *command) bool { return true }, "\n")
	b.WriteString("For every command: --help, --no-color (or set NO_COLOR)\n\nocluso help COMMAND      options and examples\nocluso help exit-codes   what a script can rely on\n")
	return b.String()
}

func (a *App) writeCommands(b *strings.Builder, want func(*command) bool, between string) {
	wide := 0
	for _, c := range commands {
		if c.group != "" && want(c) {
			wide = max(wide, len(c.name))
		}
	}
	for _, g := range groups {
		first := true
		for _, c := range commands {
			if c.group == g && want(c) {
				if first {
					b.WriteString(a.paint(a.Stdout, bold, g) + "\n")
					first = false
				}
				b.WriteString(hang("  "+pad(c.name, wide)+"  ", c.short, a.helpWidth()))
			}
		}
		b.WriteString(between)
	}
}

func (a *App) commandHelp(c *command) string {
	var b strings.Builder
	width := a.helpWidth()
	head := func(s string) { b.WriteString("\n" + a.paint(a.Stdout, bold, s) + "\n") }
	b.WriteString(hang("", sentence(c.short), width))
	if c.long != "" {
		b.WriteString(hang("", c.long, width))
	}
	if c.human {
		b.WriteString("Only for you: AI agents can't run it.\n")
	}
	head("Usage")
	for _, u := range c.usage {
		b.WriteString(strings.TrimRight("  ocluso "+u, " ") + "\n")
	}
	if len(c.aliases) > 0 && c.aliases[0][0] != '-' {
		b.WriteString("  (also: " + strings.Join(c.aliases, ", ") + ")\n")
	}
	if len(c.opts) > 0 {
		wide := 0
		for _, o := range c.opts {
			if n := len(o.label()); n <= 24 {
				wide = max(wide, n)
			}
		}
		long := len(c.opts) > 14 // add and edit: what most people need comes first
		for _, part := range []struct {
			title string
			rare  bool
		}{{"Options", false}, {"Less common", true}} {
			if part.rare && !long {
				break
			}
			head(part.title)
			for _, o := range c.opts {
				if long && rareOptions[o.long] != part.rare {
					continue
				}
				text := o.help
				if strings.Contains(o.values, "|") {
					text += " (" + strings.ReplaceAll(o.values, "|", ", ") + ")"
				}
				b.WriteString(hang("  "+pad(o.label(), wide)+"  ", text, width))
			}
		}
	}
	head("Examples")
	for _, e := range c.ex {
		b.WriteString("  " + a.paint(a.Stdout, dim, "# "+e[0]) + "\n  " + e[1] + "\n")
	}
	if c.see != "" {
		b.WriteString("\nSee also: " + c.see + "\n")
	}
	return b.String()
}

var rareOptions = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields("field from-rc command-env warn no-touch-id no-stand-in base-url ca-file header check-cmd check-url check-header with api-url note json force store clear-check") {
		m[n] = true
	}
	return m
}()

func (o option) label() string {
	s := "    --" + o.long
	if o.short != "" {
		s = "-" + o.short + ", --" + o.long
	}
	if o.arg != "" && !strings.HasPrefix(o.arg, "[") {
		s += " "
	}
	return s + o.arg
}

func sentence(s string) string {
	if !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, ")") {
		s += "."
	}
	return upperFirst(s)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// helpWidth is the line length for running text.
func (a *App) helpWidth() int {
	if w := a.width(); w > 0 {
		return min(w, 100)
	}
	return 80
}

// hang writes text after label, wrapped under itself. If there is too little
// room next to the label, the text goes below it.
func hang(label, text string, width int) string {
	indent := len([]rune(label))
	var b strings.Builder
	if width-indent < 24 && indent > 4 {
		b.WriteString(strings.TrimRight(label, " ") + "\n")
		indent = 4
		label = "    "
	}
	b.WriteString(label + wrap(text, indent, width))
	return b.String() + "\n"
}

// wrap breaks text into lines; all but the first are indented.
func wrap(text string, indent, width int) string {
	var b strings.Builder
	at := indent
	for i, w := range strings.Fields(text) {
		n := len([]rune(w))
		if i > 0 && at+1+n > width {
			b.WriteString("\n" + strings.Repeat(" ", indent))
			at = indent
		} else if i > 0 {
			b.WriteString(" ")
			at++
		}
		b.WriteString(w)
		at += n
	}
	return b.String()
}

// manPage is the same table as a manual page.
func manPage() string {
	esc := func(s string) string {
		s = strings.NewReplacer(`\`, `\e`, "-", `\-`, "'", `\(aq`).Replace(s)
		if strings.HasPrefix(s, ".") {
			s = `\&` + s
		}
		return s
	}
	var b strings.Builder
	fmt.Fprintf(&b, ".TH OCLUSO 1 \"\" \"ocluso %s\" \"User Commands\"\n.SH NAME\nocluso \\- keeps API keys out of files, chats and logs\n.SH SYNOPSIS\n.B ocluso\n.RI [ COMMAND ]\n.RI [ options ]\n", esc(Version))
	b.WriteString(".SH DESCRIPTION\nKeys live in your keychain or secret manager. Commands and AI agents can use them, and their output never shows them.\nWithout a command, ocluso sets itself up, or shows which keys need you.\n")
	for _, g := range groups {
		b.WriteString(".SH " + strings.ToUpper(g) + "\n")
		for _, c := range commands {
			if c.group != g {
				continue
			}
			b.WriteString(".SS " + esc(c.name) + "\n" + esc(sentence(c.short)) + "\n")
			if c.long != "" {
				b.WriteString(esc(c.long) + "\n")
			}
			b.WriteString(".PP\n.nf\n")
			for _, u := range c.usage {
				b.WriteString(".B " + esc(strings.TrimSpace("ocluso "+u)) + "\n")
			}
			b.WriteString(".fi\n")
			for _, o := range c.opts {
				b.WriteString(".TP\n.B " + esc(strings.TrimSpace(o.label())) + "\n" + esc(o.help) + "\n")
			}
			b.WriteString(".PP\nExamples:\n.nf\n")
			for _, e := range c.ex {
				b.WriteString("  " + esc("# "+e[0]) + "\n  " + esc(e[1]) + "\n")
			}
			b.WriteString(".fi\n")
		}
	}
	b.WriteString(".SH EXIT STATUS\n.nf\n" + esc(exitCodes) + "\n.fi\n.SH ENVIRONMENT\n.TP\n.B NO_COLOR\nNo colours.\n.TP\n.B OCLUSO_HOME\nWhere ocluso keeps names and settings, never values (default: ~/.config/ocluso).\n" +
		".TP\n.B OCLUSO_NO_START_HINT\nSet in your shell file: the terminal no longer says what to type when a program is started without ocluso in a folder whose .env has references.\n" +
		".TP\n.B OCLUSO_NO_ENV_NOTE\nSet in your shell file: the terminal no longer says when a key was exported in it, nor that gh auth token gave gh's own login.\n" +
		".TP\n.B OCLUSO_NO_UPDATE_CHECK\nSet it to 1 and ocluso doesn't look for new versions, whatever ocluso updates says.\n")
	b.WriteString(".SH SEE ALSO\nhttps://github.com/ocluso/ocluso\n")
	return b.String()
}

// --- did you mean ----------------------------------------------------------------

// nearest returns the candidate closest to word, if it is close enough to be
// a typo or the start of it.
func nearest(word string, candidates []string) string {
	w := strings.ToLower(word)
	best, at := "", max(1, len(w)/3)+1
	for _, c := range candidates {
		l := strings.ToLower(c)
		if l == w {
			return c
		}
		if d := distance(w, l); d < at {
			best, at = c, d
		}
	}
	if best == "" && len(w) >= 3 {
		for _, c := range candidates {
			if l := strings.ToLower(c); strings.HasPrefix(l, w) || strings.Contains(l, w) && len(w) >= 4 {
				return c
			}
		}
	}
	return best
}

// distance counts the edits between two words; two swapped letters are one.
func distance(a, b string) int {
	if len(a) > 64 || len(b) > 64 {
		return 64
	}
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}

// typed repeats a word the user typed, unless it could be a pasted key.
func typed(s string) string {
	if s == "" || looksLikeKey(s) || len(s) > 60 {
		return ""
	}
	return " " + printable(s)
}

// unknownCommand explains what to type instead. It is not a place for the
// whole help text: that hides the one line that matters.
func (a *App) unknownCommand(word string, rest []string) error {
	msg := fmt.Sprintf("Unknown command%s.", typed(word))
	var names []string
	for _, c := range commands {
		if c.group != "" {
			names = append(names, c.name)
			for _, x := range c.aliases {
				if x[0] != '-' {
					names = append(names, x)
				}
			}
		}
	}
	guess := ""
	for _, c := range commands { // a word people try for it
		if contains(strings.Fields(c.also), strings.ToLower(word)) {
			guess = c.name
		}
	}
	f, err := a.load()
	if err != nil {
		f = &store.File{}
	}
	_, perr := runner.LookPath(word, "")
	switch {
	case looksLikeKey(word):
		return exitError{exitUsage, "ocluso: that looks like a key. It is in your shell history now, so replace it at its provider, then store the new one with: ocluso add NAME"}
	case guess != "":
		msg += " Did you mean " + guess + "?"
	case f.Get(word) != nil:
		msg = fmt.Sprintf("%s is a key, not a command.\n  ocluso list %[1]s --all     about it\n  ocluso run -t %[1]s -- COMMAND   use it", word)
		return exitError{exitUsage, "ocluso: " + msg}
	case perr == nil && len(rest) > 0 && !strings.Contains(word, "/"):
		msg += fmt.Sprintf("\nTo run %s with your keys: ocluso run -- %[1]s ...", word)
		return exitError{exitUsage, "ocluso: " + msg}
	default:
		if guess = nearest(word, names); guess != "" {
			msg += " Did you mean " + guess + "?"
		}
	}
	help := "ocluso help"
	if guess != "" {
		help += " " + guess
	}
	return exitError{exitUsage, "ocluso: " + msg + "\nTry: " + help}
}

// noToken is the error for a name that is not stored.
func noToken(f *store.File, name string) error {
	if looksLikeKey(name) {
		return fmt.Errorf("that looks like a key, not the name of one. Names: ocluso list")
	}
	if f != nil {
		names := []string{}
		for _, t := range f.Tokens {
			names = append(names, t.Name)
		}
		if n := nearest(name, names); n != "" {
			return fmt.Errorf("unknown token %s. Did you mean %s?", printable(name), n)
		}
		if t := f.ByEnv(name); t != nil {
			return fmt.Errorf("unknown token %s. $%s comes from %s", name, name, t.Name)
		}
	}
	return fmt.Errorf("unknown token %s. Names: ocluso list   Add it: ocluso add %s", printable(name), printable(name))
}

// subcommands are the first words of commands that have them.
var subcommands = map[string][]string{"backend": {"set"}, "mcp-keys": {"move", "pin", "approve"}, "kube": {"move", "restore", "approve", "protect", "unprotect", "allow"}, "project": {"init", "check", "show"}, "decoy": {"plant", "list", "ls", "remove", "rm", "test"}, "formats": {"test"}, "shims": {"list", "sync", "add", "rm", "optional", "required"}}

func badSub(c *command, rest []string) error {
	subs := subcommands[c.name]
	if subs == nil || len(rest) == 0 || strings.HasPrefix(rest[0], "-") || contains(subs, rest[0]) {
		return nil
	}
	msg := fmt.Sprintf("%s has no%s.", c.name, firstNonEmpty(typed(rest[0]), " such thing"))
	if n := nearest(rest[0], subs); n != "" {
		return usageError{msg + " Did you mean " + c.name + " " + n + "?"}
	}
	return usageError{msg + " It has: " + strings.Join(subs, ", ")}
}

var optionWord = regexp.MustCompile(`--?[a-z][a-z-]*`)

// tryLine is the example that fits a usage error best.
func tryLine(c *command, rest []string, msg string) string {
	if c == nil || len(c.ex) == 0 {
		return ""
	}
	best, score := "", 0
	_, meant, _ := strings.Cut(msg, "Did you mean --")
	if o := c.option(strings.TrimSuffix(meant, "?")); o != nil {
		words := []string{"ocluso", c.name}
		if strings.HasPrefix(c.usage[0], c.name+" NAME") {
			words = append(words, "NAME")
		}
		words = append(words, "--"+o.long+strings.TrimPrefix(" "+o.arg, " ["))
		if strings.HasPrefix(o.arg, "[") {
			words[len(words)-1] = "--" + o.long
		}
		return strings.TrimSpace(strings.Join(words, " "))
	}
	if _, sub, ok := strings.Cut(msg, "Did you mean "+c.name+" "); ok {
		rest = []string{strings.TrimSuffix(sub, "?")}
	}
	for _, e := range c.ex {
		if !strings.Contains(e[1], "ocluso "+c.name) {
			continue
		}
		n := 1
		words := rest[:min(1, len(rest)):min(1, len(rest))]
		if !strings.HasPrefix(msg, "ocluso ") { // not the whole usage text, which names every option
			words = append(words, optionWord.FindAllString(msg, -1)...)
		}
		for _, w := range words {
			for _, have := range strings.Fields(e[1])[1:] {
				if have == w || strings.HasPrefix(have, w+"=") {
					n++
				}
			}
		}
		if n > score {
			best, score = e[1], n
		}
	}
	if best == "" {
		best = strings.TrimSpace("ocluso " + c.usage[0])
	}
	return best
}

// --- people and pipes --------------------------------------------------------------

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	green  = "32"
	yellow = "33"
)

// colour reports whether w is a terminal a person wants colour on. Colour only
// ever repeats what the words say.
func (a *App) colour(w any) bool {
	f, ok := w.(*os.File)
	return ok && !a.plain && !a.Agent && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && os.Getenv("TERM") != "" && isTerminal(f)
}

func (a *App) paint(w any, style, s string) string {
	if s == "" || style == "" || !a.colour(w) {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-len([]rune(s))))
}

type cell struct{ text, style string }

// stacked prints each row as a few lines, w wide. A column without a heading
// has no label.
func (a *App) stacked(head []string, rows [][]cell, w int) {
	for _, r := range rows {
		a.printf("%s\n", a.paint(a.Stdout, bold, r[0].text))
		for i := 1; i < len(head); i++ {
			label := "  "
			if head[i] != "" {
				label += upperFirst(strings.ToLower(head[i])) + ": "
			}
			a.printf("%s%s\n", label, a.paint(a.Stdout, r[i].style, wrap(r[i].text, 4, w-len(label)+4)))
		}
	}
}

// table prints rows in columns. In a terminal that is too narrow for them,
// each row becomes a few labelled lines, which also read well aloud.
func (a *App) table(head []string, rows [][]cell) {
	wide := make([]int, len(head))
	for i, h := range head {
		wide[i] = len(h)
		for _, r := range rows {
			wide[i] = max(wide[i], len([]rune(r[i].text)))
		}
	}
	total := 0
	for _, w := range wide {
		total += w + 2
	}
	if w := a.width(); w > 0 && total-2 > w {
		a.stacked(head, rows, w)
		return
	}
	line := func(cells []cell) {
		var b strings.Builder
		for i, c := range cells {
			s := c.text
			if i < len(cells)-1 {
				s = pad(s, wide[i]+2)
			}
			b.WriteString(a.paint(a.Stdout, c.style, s))
		}
		a.printf("%s\n", strings.TrimRight(b.String(), " "))
	}
	var h []cell
	for _, s := range head {
		h = append(h, cell{s, bold})
	}
	line(h)
	for _, r := range rows {
		line(r)
	}
}
