// Package update finds out whether a newer ocluso was released. It only finds
// out: nothing here downloads or installs anything.
//
// The question is a HEAD request for the project's "latest release" page on
// GitHub, whose answer is a redirect to that release's tag. It is the same for
// everybody: no version, no id, nothing about the person, their keys or their
// computer. Of the answer, only three numbers are used. Nothing else in it is
// kept, printed, opened or followed.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// Page answers with a redirect to the newest release that is no draft and
	// no prerelease. If the project moves, GitHub answers with the page's new
	// address first; that is no answer here, so the check then finds nothing.
	Page = "https://github.com/ocluso/ocluso/releases/latest"

	tagPage = "https://github.com/ocluso/ocluso/releases/tag/"

	// Every is how often GitHub is asked at most, whether it answers or not,
	// and how often a person is told about the same version at most.
	Every = 24 * time.Hour

	// OffEnv switches the check and the notice off, for managed computers.
	OffEnv = "OCLUSO_NO_UPDATE_CHECK"
)

// Version is a published release. The zero value is none.
type Version struct{ Major, Minor, Patch int }

func (v Version) String() string {
	return strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) + "." + strconv.Itoa(v.Patch)
}

func (v Version) less(w Version) bool {
	if v.Major != w.Major {
		return v.Major < w.Major
	}
	if v.Minor != w.Minor {
		return v.Minor < w.Minor
	}
	return v.Patch < w.Patch
}

const number = `(0|[1-9][0-9]{0,4})`

var (
	released = regexp.MustCompile(`\Av?` + number + `\.` + number + `\.` + number + `\z`)
	running  = regexp.MustCompile(`\Av?` + number + `\.` + number + `\.` + number + `(-[0-9A-Za-z.-]+)?\z`)
	ahead    = regexp.MustCompile(`\A-[0-9]+-g[0-9a-f]+\z`) // git describe: commits after that release
)

func numbers(m []string) (v Version) {
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	v.Patch, _ = strconv.Atoi(m[3])
	return v
}

// Parse reads the version of a published release: v1.2.3 or 1.2.3, and
// nothing before, after or in between.
func Parse(s string) (Version, bool) {
	m := released.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	return numbers(m), true
}

// Known reports whether mine is a version that releases can be compared with.
// A build outside git, or without its tags, isn't.
func Known(mine string) bool { return running.MatchString(mine) }

// Newer reports whether the release latest is newer than the running version:
// a release, a prerelease of one (v1.2.3-rc1), or a build from source some
// commits after one (v1.2.3-4-gabc1234).
func Newer(latest Version, mine string) bool {
	m := running.FindStringSubmatch(mine)
	if m == nil {
		return false
	}
	v := numbers(m)
	if m[4] != "" && !ahead.MatchString(m[4]) { // before the release it is named after
		return !latest.less(v)
	}
	return v.less(latest)
}

// Latest asks GitHub for the newest release.
func Latest(ctx context.Context, c *http.Client, page string) (Version, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, page, nil)
	if err != nil {
		return Version{}, err
	}
	req.Header.Set("User-Agent", "ocluso") // without a version
	once := *c
	once.Jar = nil
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := once.Do(req)
	if err != nil {
		return Version{}, errors.New("GitHub was not reached")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return Version{}, errors.New("GitHub named no release")
	}
	tag, ok := strings.CutPrefix(resp.Header.Get("Location"), tagPage)
	v, valid := Parse(tag)
	if !ok || !valid {
		return Version{}, errors.New("GitHub named no release")
	}
	return v, nil
}

// State is what is remembered between commands, in a file.
type State struct {
	Asked  time.Time `json:"asked,omitzero"`   // when GitHub was last asked, answer or not
	Latest string    `json:"latest,omitempty"` // the newest release it named
	Told   string    `json:"told,omitempty"`   // the version a person was last told about, in a terminal
	ToldAt time.Time `json:"told_at,omitzero"`
}

// File is where the state is kept in ocluso's folder.
func File(dir string) string { return filepath.Join(dir, "update-check.json") }

// Read returns the state. What can't be read is as if it had never been written.
func Read(path string) (s State) {
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return State{}
	}
	return s
}

// Known returns the newest release that GitHub named, if any.
func (s State) Known() (Version, bool) { return Parse(s.Latest) }

func due(last, now time.Time) bool {
	return now.Sub(last) >= Every || last.After(now) // a clock that was wrong
}

// Due reports whether GitHub may be asked again.
func (s State) Due(now time.Time) bool { return due(s.Asked, now) }

var errBusy = errors.New("another ocluso is at it")

// change edits the state while no other ocluso does. It never waits.
func change(path string, fn func(*State) bool) error {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	s := Read(path)
	if !fn(&s) {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp" // only the holder of the lock writes it
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Check asks GitHub if that is due, and keeps the answer. The day counts from
// before the question, so a computer that is offline asks once a day too.
func Check(ctx context.Context, path string, now time.Time, ask func(context.Context) (Version, error)) error {
	mine := false
	if err := change(path, func(s *State) bool {
		if mine = s.Due(now); mine {
			s.Asked = now.UTC()
		}
		return mine
	}); err != nil || !mine {
		return err
	}
	v, err := ask(ctx)
	if err != nil {
		return err
	}
	return change(path, func(s *State) bool { s.Latest = v.String(); return true })
}

// Tell returns the release to tell a person about now, if there is one, and
// remembers that they were told.
func Tell(path, mine string, now time.Time) (Version, bool) {
	is := func(s State) (Version, bool) {
		v, ok := s.Known()
		return v, ok && Newer(v, mine) && (s.Told != v.String() || due(s.ToldAt, now))
	}
	if _, ok := is(Read(path)); !ok { // nearly always: nothing is locked or written
		return Version{}, false
	}
	var v Version
	told := false
	if change(path, func(s *State) bool {
		if v, told = is(*s); told {
			s.Told, s.ToldAt = v.String(), now.UTC()
		}
		return told
	}) != nil {
		return Version{}, false // not written down: it would be said after every command
	}
	return v, told
}
