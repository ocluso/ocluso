package commitcheck

import (
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/dotenv"
)

// Passwords in a command have no format of their own: what is around them says
// what they are.

const word = `("[^"]*"|'[^']*'|[^\s;&|"'` + "`" + `]+)`

var (
	cmdAssignRe = regexp.MustCompile(`(?:^|[\s;&|("'` + "`" + `])([A-Za-z_][A-Za-z0-9_]*)=` + word)
	cmdNameRe   = regexp.MustCompile(`(?i)(?:TOKEN|SECRET|API_?KEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|PASSPHRASE|_PWD$|_PASS$|_PAT$|^PAT_)`)
	cmdNotRe    = regexp.MustCompile(`(?i)TOKENS|TOKENIZ`) // and dotenv.SettingName
	cmdFlagRe   = regexp.MustCompile(`(?i)(?:^|\s)--?((?:[a-z0-9]+-)*(?:password|passwd|passphrase|token|api-?key|access-?key|secret-?key)|(?:[a-z0-9]+-)+secret)(?:=|\s+)` + word)
	cmdHeaderRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|api-key|apikey|private-token|x-auth-token|x-access-token)\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?([^\s"'` + "`" + `\\,;&|]+)`)
	cmdSSHRe    = regexp.MustCompile(`\bsshpass\s+-p\s*` + word)
	cmdMySQLRe  = regexp.MustCompile(`\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)(?:\s[^;&|]*?)?\s-p("[^"]+"|'[^']+'|[^\s;&|"'-][^\s;&|"']*)`)
	cmdUserRe   = regexp.MustCompile(`\bcurl(?:\s[^;&|]*?)?\s(?:-u|--user)(?:=|\s*)["']?[^\s"':]*:([^\s"']+)`)
	cmdJSONRe   = regexp.MustCompile(`\\?["']([A-Za-z_][A-Za-z0-9_-]*)\\?["']\s*:\s*\\?["']([^"'\\\s]+)`)
	cmdURLRe    = regexp.MustCompile(`://[^/\s"'@:]*:([^/\s"'@]+)@(\[[^\]\s]*\]|[^/\s"':?]*)`)

	localHostRe = regexp.MustCompile(`(?i)^(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1?\]|host\.docker\.internal)$`)
	letterRe    = regexp.MustCompile(`[A-Za-z]`)
	digitRe     = regexp.MustCompile(`[0-9]`)
	camelRe     = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	oneCaseRe   = regexp.MustCompile(`^(?:[a-z]+|[A-Z]+|[0-9:.,/-]+)$`) // also a port, a date or an address
)

// typed reports whether v can be a password that somebody gave a command. A
// variable, a placeholder or an ordinary word is not.
func typed(v string) bool {
	if len(v) < 8 || strings.ContainsAny(v, "$<>{}") || strings.Contains(v, "...") || strings.Contains(v, "***") || oneCaseRe.MatchString(v) {
		return false
	}
	l := strings.ToLower(v)
	for _, w := range fakeWords {
		if strings.Contains(l, w) && w != "test" && w != "123456" && w != "abcdef" {
			return false
		}
	}
	// A path to a file with the key in it.
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "@") {
		return false
	}
	return true
}

// snake writes a JSON key as a variable's name: tokenEndpoint is TOKEN_ENDPOINT.
func snake(n string) string {
	n = camelRe.ReplaceAllString(n, "${1}_$2")
	return strings.ToUpper(strings.ReplaceAll(n, "-", "_"))
}

// Command returns the keys in a command line: stored ones, those with a known
// format, and passwords that the command names as such. Found.Kind is then the
// variable, flag or header, and such a password is only a possible key.
func (f *Finder) Command(cmd string) []Found {
	out := f.Spans([]byte(cmd))
	free := func(start, end int) bool {
		for _, x := range out {
			if start < x.End && x.Start < end {
				return false
			}
		}
		return true
	}
	// add takes the word at [start, end), without its quotes.
	add := func(kind string, start, end int, random bool) {
		v := cmd[start:end]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			start, end = start+1, end-1
		}
		v = cmd[start:end]
		if !typed(v) || random && !(len(v) >= 16 && letterRe.MatchString(v) && digitRe.MatchString(v)) || !free(start, end) {
			return
		}
		out = append(out, Found{Start: start, End: end, Kind: kind, Possible: InCommand})
	}
	for _, m := range cmdAssignRe.FindAllStringSubmatchIndex(cmd, -1) {
		if n := cmd[m[2]:m[3]]; cmdNameRe.MatchString(n) && !cmdNotRe.MatchString(n) && !dotenv.SettingName(n) {
			add(n, m[4], m[5], false)
		}
	}
	for _, m := range cmdJSONRe.FindAllStringSubmatchIndex(cmd, -1) {
		if n := cmd[m[2]:m[3]]; cmdNameRe.MatchString(strings.ReplaceAll(n, "-", "_")) && !cmdNotRe.MatchString(n) && !dotenv.SettingName(snake(n)) {
			add(n, m[4], m[5], false)
		}
	}
	for _, m := range cmdFlagRe.FindAllStringSubmatchIndex(cmd, -1) {
		add("--"+cmd[m[2]:m[3]], m[4], m[5], false)
	}
	for _, m := range cmdHeaderRe.FindAllStringSubmatchIndex(cmd, -1) {
		add(cmd[m[2]:m[3]]+" header", m[4], m[5], true)
	}
	for _, x := range []struct {
		re   *regexp.Regexp
		kind string
	}{{cmdSSHRe, "ssh password"}, {cmdMySQLRe, "MySQL password"}, {cmdUserRe, "password for curl"}} {
		for _, m := range x.re.FindAllStringSubmatchIndex(cmd, -1) {
			add(x.kind, m[2], m[3], false)
		}
	}
	for _, m := range cmdURLRe.FindAllStringSubmatchIndex(cmd, -1) {
		if !localHostRe.MatchString(cmd[m[4]:m[5]]) {
			add("password in an address", m[2], m[3], false)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}
