package dotenv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ocluso/ocluso/internal/project"
)

// New is a file that doesn't exist yet. Write makes it, readable only by the
// user, unless somebody else did meanwhile.
func New(path string) *File { return &File{Path: path, isNew: true} }

// With returns f with a line NAME= at the end for each name it doesn't have.
// They are on the disk only once Write is called.
func (f *File) With(names []string) *File {
	g := *f
	disk := f.disk()
	g.before = &disk
	g.nl = "\n"
	if strings.Contains(f.Src, "\r\n") {
		g.nl = "\r\n"
	}
	has := map[string]bool{}
	for _, e := range f.Entries {
		has[e.Var] = true
	}
	for _, n := range names {
		if has[n] {
			continue
		}
		has[n] = true
		if g.Src != "" && !strings.HasSuffix(g.Src, "\n") {
			g.Src += g.nl
		}
		g.Src += n + "=" + g.nl
		g.added = append(g.added, n)
	}
	g.Entries = Parse(g.Src)
	return &g
}

// Trim takes out of src, the new text, the lines With added that got no value.
func (f *File) Trim(src string) string {
	for _, n := range f.added {
		l := "\n" + n + "=" + f.nl
		if i := strings.LastIndex("\n"+src, l); i >= 0 {
			src = src[:i] + src[i+len(l)-1:]
		}
	}
	return src
}

// Same reports whether the disk still has what was read.
func (f *File) Same() bool {
	now, err := Load(f.Path)
	if f.isNew {
		return errors.Is(err, os.ErrNotExist)
	}
	return err == nil && !now.Link && now.Src == f.disk()
}

func (f *File) disk() string {
	if f.before != nil {
		return *f.before
	}
	return f.Src
}

func (f *File) creatable() error {
	if _, err := os.Lstat(f.Path); err == nil {
		return errors.New(project.Printable(f.Path) + " is there now; run this again")
	}
	if syscall.Access(filepath.Dir(f.Path), 2) != nil { // W_OK
		return errors.New("the folder of " + project.Printable(f.Path) + " is read-only")
	}
	return nil
}

func (f *File) create(data string) error {
	nf, err := os.OpenFile(f.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = nf.WriteString(data)
	if err = errors.Join(err, nf.Sync(), nf.Close()); err != nil {
		os.Remove(f.Path)
	}
	return err
}
