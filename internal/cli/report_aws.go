package cli

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/decoy"
)

// ~/.aws holds more than credentials: the AWS CLI's and SSO's caches, and
// copies people keep themselves. A real Mac had a key pair from 2021 in two
// bare files next to credentials, readable by every user. So the report looks
// at every small file there, and keeps temporary keys apart: they end by
// themselves, a key in credentials without a session token doesn't.

const (
	awsFileMax  = 64 << 10 // a bigger file is no key file
	awsFilesMax = 400
	awsDepth    = 4 // ~/.aws/sso/cache/x.json is 3
)

// awsSpot is one file, or one folder of cache files, that holds AWS keys.
type awsSpot struct {
	where     string
	names     []string
	values    []string // never shown
	temporary bool
	others    bool // another user of this computer can read it
	dir       bool
}

var (
	awsBareSecret = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	awsTempMark   = regexp.MustCompile(`(?i)aws_session_token|aws_security_token|"sessionToken"`)
	awsTempID     = regexp.MustCompile(`\bASIA[A-Z2-7]{16}\b`)
	awsINI        = regexp.MustCompile(`(?m)^\s*\[[^\]\n]+\]`)
)

// awsFiles finds the AWS keys in the small files of ~/.aws, and in the
// credentials and config files wherever AWS_SHARED_CREDENTIALS_FILE and
// AWS_CONFIG_FILE put them.
func awsFiles(home string) []awsSpot {
	root := filepath.Join(home, ".aws")
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if len(files) >= awsFilesMax {
			return fs.SkipAll
		}
		if err != nil {
			return fs.SkipDir
		}
		depth := strings.Count(strings.TrimPrefix(p, root), string(filepath.Separator))
		if d.IsDir() {
			if depth >= awsDepth {
				return fs.SkipDir
			}
			return nil
		}
		// A link is followed only for the two files AWS tools read: dotfiles
		// often link those. Another may lead anywhere.
		if d.Type()&fs.ModeSymlink != 0 && (depth != 1 || d.Name() != "credentials" && d.Name() != "config") {
			return nil
		}
		files = append(files, p)
		return nil
	})
	for _, p := range []string{awsCredentials(), awsConfigFile(home)} {
		if !slices.Contains(files, p) {
			files = append(files, p)
		}
	}
	finder := commitcheck.NewFinder(nil)
	var out []awsSpot
	caches := map[string]*awsSpot{} // folder -> its cache files, as one
	var cacheOrder []string
	for _, file := range files {
		b := readPlain(file, awsFileMax)
		if len(b) == 0 {
			continue
		}
		for _, s := range awsFileKeys(file, b, finder) {
			s.others = othersRead(home, file)
			if s.dir {
				dir := filepath.Dir(file)
				c := caches[dir]
				if c == nil {
					c = &awsSpot{where: dir, temporary: true, dir: true}
					caches[dir] = c
					cacheOrder = append(cacheOrder, dir)
				}
				c.values = append(c.values, s.values...)
				c.names = append(c.names, filepath.Base(file))
				c.others = c.others || s.others
				continue
			}
			out = append(out, s)
		}
	}
	for _, d := range cacheOrder {
		c := caches[d]
		c.names = []string{plural(len(c.names), "file")}
		out = append(out, *c)
	}
	return out
}

func awsConfigFile(home string) string {
	if p := os.Getenv("AWS_CONFIG_FILE"); p != "" {
		return p
	}
	return filepath.Join(home, ".aws", "config")
}

// awsFileKeys reads one file: profiles, a cache, or anything else with a key.
func awsFileKeys(file string, b []byte, finder *commitcheck.Finder) []awsSpot {
	text := string(b)
	// A profile in an INI file, as AWS tools write them.
	if awsINI.MatchString(text) {
		if spots := awsProfileKeys(file, text); spots != nil {
			return spots
		}
	}
	// SSO's sign-in, which the AWS CLI keeps in ~/.aws/sso/cache.
	var doc map[string]any
	if json.Unmarshal(b, &doc) == nil {
		if v, _ := doc["accessToken"].(string); len(v) >= 16 {
			return []awsSpot{{where: file, names: []string{"SSO sign-in"}, values: []string{v}, temporary: true, dir: true}}
		}
	}
	var vs, kinds []string
	for _, x := range finder.Spans(b) {
		if x.Kind == "AWS access key" { // only its ID: the secret is the key
			continue
		}
		vs = append(vs, string(b[x.Start:x.End]))
		if !contains(kinds, x.Kind) {
			kinds = append(kinds, x.Kind)
		}
	}
	// A bare secret, alone in its file.
	if t := strings.TrimSpace(text); len(vs) == 0 && awsBareSecret.MatchString(t) {
		for _, x := range finder.Spans([]byte("aws_secret_access_key=" + t)) {
			if x.Kind != "AWS access key" {
				vs, kinds = append(vs, t), []string{"AWS secret key, alone in its file"}
			}
		}
	}
	if len(vs) == 0 {
		return nil
	}
	temp := awsTempMark.MatchString(text) || awsTempID.MatchString(text) && !strings.Contains(text, "AKIA")
	return []awsSpot{{where: file, names: kinds, values: vs, temporary: temp, dir: temp && json.Valid(b)}}
}

// awsProfileKeys sorts the profiles of a credentials or config file into
// those with a key that lasts and those with a temporary one.
func awsProfileKeys(file, text string) []awsSpot {
	type prof struct {
		secret string
		temp   bool
	}
	by := map[string]*prof{}
	var order []string
	awsSections(strings.Split(text, "\n"), func(_ int, profile, key, value string) {
		profile = strings.TrimSpace(strings.TrimPrefix(profile, "profile "))
		p := by[profile]
		if p == nil {
			p = &prof{}
			by[profile] = p
			order = append(order, profile)
		}
		switch key {
		case "aws_secret_access_key":
			p.secret = value
		case "aws_session_token", "aws_security_token":
			p.temp = true
		case "aws_access_key_id":
			p.temp = p.temp || strings.HasPrefix(value, "ASIA")
		}
	})
	lasting := awsSpot{where: file}
	temporary := awsSpot{where: file, temporary: true}
	known := decoy.Known()
	for _, name := range order {
		p := by[name]
		if len(p.secret) < 16 || known.Is(p.secret) { // ocluso's own decoy is not named
			continue
		}
		s := &lasting
		if p.temp {
			s = &temporary
		}
		s.names, s.values = append(s.names, printable(name)), append(s.values, p.secret)
	}
	var out []awsSpot
	for _, s := range []awsSpot{lasting, temporary} {
		if len(s.values) > 0 {
			s.names = []string{profilesText(s.names)}
			out = append(out, s)
		}
	}
	return out
}

func profilesText(names []string) string {
	if len(names) == 1 {
		return "profile " + names[0]
	}
	return "profiles " + strings.Join(names, ", ")
}

// othersRead reports whether another user of this computer can read path:
// the file lets them, and so does every folder from it up to home. On a Mac
// every user is in the group staff; elsewhere a user's group is usually their
// own.
func othersRead(home, path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	m := fi.Mode().Perm()
	world, group := m&0o004 != 0, m&0o040 != 0
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && runtime.GOOS != "darwin" && int(st.Gid) == os.Getgid() {
		group = false
	}
	for d := filepath.Dir(path); world || group; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil {
			return false
		}
		world = world && di.Mode().Perm()&0o001 != 0
		group = group && di.Mode().Perm()&0o010 != 0
		if d == home || d == filepath.Dir(d) {
			break
		}
	}
	return world || group
}

// chmodFix is the command that keeps other users out.
func chmodFix(s awsSpot) string {
	if s.dir {
		return "chmod -R go= " + shellPath(s.where)
	}
	return "chmod 600 " + shellPath(s.where)
}

// shellPath is a path to paste into a shell, with ~ where it helps.
func shellPath(p string) string {
	if t := tilde(p); strings.HasPrefix(t, "~/") && shellQuoteIf(t[2:]) == t[2:] {
		return t
	}
	return shellQuoteIf(p)
}

// reportAWS lists what awsFiles found: keys that last, and temporary ones.
func (a *App) reportAWS(home string, lasting, temporary *reportPlace) {
	temporary.Temporary = true
	for _, s := range awsFiles(home) {
		p := lasting
		if s.temporary {
			p = temporary
		}
		it := p.add(printable(tilde(s.where)), s.names, s.values...)
		if it.Keys == 0 {
			continue
		}
		if s.others {
			it.OthersCanRead, it.KeepOut = true, chmodFix(s)
		}
		it.Fix = awsFix(s)
	}
}

// awsFix is what to do about one file in ~/.aws; "" for temporary keys,
// which end by themselves. The report and the app's Clean up page say the same.
func awsFix(s awsSpot) string {
	switch {
	case s.temporary:
		return ""
	case s.where == awsCredentials() && len(s.names) > 0 && strings.HasPrefix(s.names[0], "profile"):
		return "ocluso logins move aws"
	case s.others:
		return "if nothing uses this copy, delete it. Others could read it, so replace the key at AWS too"
	}
	return "if nothing uses this copy, delete it"
}
