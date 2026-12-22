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
	cmdLoginRe  = regexp.MustCompile(`\b(?:docker|podman|nerdctl|buildah|skopeo|oras|helm\s+registry)\s+login\b(?:\s[^;&|]*?)?\s-p(?:=|\s+)` + word)
	cmdUserRe   = regexp.MustCompile(`\bcurl(?:\s[^;&|]*?)?\s(?:-u|--user)(?:=|\s*)["']?[^\s"':]*:([^\s"']+)`)
	cmdJSONRe   = regexp.MustCompile(`\\?["']([A-Za-z_][A-Za-z0-9_-]*)\\?["']\s*:\s*\\?["']([^"'\\\s]+)`)
	cmdURLRe    = regexp.MustCompile(`://[^/\s"'@:]*:([^/\s"'@]+)@(\[[^\]\s]*\]|[^/\s"':?]*)`)

	localHostRe = regexp.MustCompile(`(?i)^(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1?\]|host\.docker\.internal)$`)
	letterRe    = regexp.MustCompile(`[A-Za-z]`)
	digitRe     = regexp.MustCompile(`[0-9]`)
	camelRe     = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	oneCaseRe   = regexp.MustCompile(`^(?:[a-z]+|[A-Z]+|[0-9:.,/-]+)$`) // also a port, a date or an address
	varNameRe   = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`) // the name of another variable
)

// typed reports whether v can be a password that somebody gave a command. A
// variable, a placeholder or an ordinary word is not.
func typed(v string) bool {
	if len(v) < 8 || strings.ContainsAny(v, "$<>{}") || strings.Contains(v, "...") || strings.Contains(v, "***") || oneCaseRe.MatchString(v) || varNameRe.MatchString(v) {
		return false
	}
	l := strings.ToLower(v)
	for _, w := range fakeWords {
		if strings.Contains(l, w) && w != "test" && w != "123456" && w != "abcdef" {
			return false
		}
	}
	// A path to a file with the key in it, or the next option.
	if strings.HasPrefix(v, "-") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "@") {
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
	out = append(out, passwords(cmd, out)...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// passwords returns the passwords that cmd names as such, outside the keys
// already found in it.
func passwords(cmd string, found []Found) []Found {
	var out []Found
	free := func(start, end int) bool {
		for _, x := range append(found, out...) {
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
	}{{cmdSSHRe, "ssh password"}, {cmdMySQLRe, "MySQL password"}, {cmdLoginRe, "registry password"}, {cmdUserRe, "password for curl"}} {
		for _, m := range x.re.FindAllStringSubmatchIndex(cmd, -1) {
			add(x.kind, m[2], m[3], false)
		}
	}
	for _, m := range cmdURLRe.FindAllStringSubmatchIndex(cmd, -1) {
		// Not docker://${IMAGE}:tag@${DIGEST}, nor a pattern: an address has no [ ] before its @.
		if !localHostRe.MatchString(cmd[m[4]:m[5]]) && !strings.ContainsAny(cmd[m[0]:m[1]], "${") && !strings.ContainsAny(cmd[m[0]:m[3]], "[]") {
			add("password in an address", m[2], m[3], false)
		}
	}
	return out
}

// yamlVarRe is NAME: value in a CI file's variables: or env:, or a step's with:.
var yamlVarRe = regexp.MustCompile(`^\s*(?:-\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*:\s+` + word + `\s*(?:#.*)?$`)

// yamlPasswords returns the password that a line of a CI file's settings
// names, outside the keys already found in it. CI often starts a throwaway
// database with POSTGRES_PASSWORD: postgres, so only a value that looks made
// by a password generator counts: 16 characters or more, letters and digits.
func yamlPasswords(line string, found []Found) []Found {
	line = strings.TrimRight(line, "\r\n")
	m := yamlVarRe.FindStringSubmatchIndex(line)
	if m == nil {
		return nil
	}
	n := line[m[2]:m[3]]
	if !cmdNameRe.MatchString(strings.ReplaceAll(n, "-", "_")) || cmdNotRe.MatchString(n) || dotenv.SettingName(snake(n)) {
		return nil
	}
	start, end := m[4], m[5]
	if v := line[start:end]; len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		start, end = start+1, end-1
	}
	v := line[start:end]
	if !typed(v) || len(v) < 16 || !letterRe.MatchString(v) || !digitRe.MatchString(v) || strings.HasPrefix(v, "*") || strings.HasPrefix(v, "&") {
		return nil
	}
	for _, x := range found {
		if start < x.End && x.Start < end {
			return nil
		}
	}
	return []Found{{Start: start, End: end, Kind: n, Possible: InCommand}}
}

// yamlFile reports whether a file that holds commands is YAML.
func yamlFile(path string) bool {
	return strings.HasSuffix(strings.ToLower(path), ".yml") || strings.HasSuffix(strings.ToLower(path), ".yaml")
}

// SecretName reports whether a variable's name plainly says it holds a secret,
// by the rules commands are checked with.
func SecretName(name string) bool {
	return cmdNameRe.MatchString(name) && !cmdNotRe.MatchString(name) && !dotenv.SettingName(name)
}

// Files that hold commands, where a password the command names is looked for
// too: scripts, build files and CI settings. Notes and docs are left out:
// their commands are examples, often with a made-up password in them.
var (
	commandExt   = []string{".sh", ".bash", ".zsh", ".ksh", ".fish", ".command", ".bat", ".cmd", ".mk", ".just", ".dockerfile"}
	commandNames = []string{
		".envrc", ".profile", ".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
		"makefile", "gnumakefile", "dockerfile", "containerfile", "justfile", ".justfile", "package.json", "jenkinsfile",
		".gitlab-ci.yml", ".travis.yml", ".drone.yml", "bitbucket-pipelines.yml", "azure-pipelines.yml", "appveyor.yml",
		"action.yml", "action.yaml", "taskfile.yml", "taskfile.yaml",
	}
	commandDirs = regexp.MustCompile(`(?i)(?:^|/)(?:\.github/workflows|\.circleci|\.buildkite)/[^/]+\.ya?ml$`)
	// #!/bin/sh, #!/usr/bin/env bash, #!/usr/bin/env -S zsh -e
	shebangRe = regexp.MustCompile(`^#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:ba|z|k|da|fi)?sh\b`)
)

// CommandFile reports whether the file at path holds commands: a script, a
// build file or CI settings.
func CommandFile(path string) bool { return commandFile(path) }

// ciNames are CI settings that run on a CI server, not here.
var ciNames = []string{".gitlab-ci.yml", ".travis.yml", ".drone.yml", "bitbucket-pipelines.yml", "azure-pipelines.yml", "appveyor.yml", "jenkinsfile"}

// CI says which CI runs the settings at path: "github", "gitlab", "circleci",
// "buildkite" or "other"; "" if path is not CI settings.
func CI(path string) string {
	base := strings.ToLower(path[strings.LastIndexByte(path, '/')+1:])
	switch m := commandDirs.FindString(path); {
	case strings.Contains(strings.ToLower(m), ".github/workflows/"):
		return "github"
	case strings.Contains(strings.ToLower(m), ".circleci/"):
		return "circleci"
	case strings.Contains(strings.ToLower(m), ".buildkite/"):
		return "buildkite"
	case base == ".gitlab-ci.yml":
		return "gitlab"
	case base == "action.yml" || base == "action.yaml":
		return "github"
	}
	for _, n := range ciNames {
		if base == n {
			return "other"
		}
	}
	return ""
}

// commandFile reports whether the file at path holds commands.
func commandFile(path string) bool {
	if commandDirs.MatchString(path) {
		return true
	}
	base := strings.ToLower(path[strings.LastIndexByte(path, '/')+1:])
	for _, n := range commandNames {
		if base == n {
			return true
		}
	}
	for _, p := range []string{"dockerfile.", "containerfile.", "makefile."} {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	for _, e := range commandExt {
		if strings.HasSuffix(base, e) {
			return true
		}
	}
	return false
}

// commandLine is the longest line read as a command. Longer ones were made by
// a program, and the names in them say nothing.
const commandLine = 4 << 10

// commandKind says what a password found by passwords is, in the list of
// things a commit would add.
func commandKind(k string) string {
	if k == "password in an address" {
		return k
	}
	return k + " in a command"
}
