package dotenv

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ocluso/ocluso/internal/project"
)

// tmpMark is in the name of the temporary file a write goes through. The name
// starts like the file itself, so an ignore rule such as .env* covers it.
const tmpMark = ".ocluso-tmp-"

// Writable says why the file can't be rewritten in place, or nil.
func (f *File) Writable() error {
	p := project.Printable(f.Path)
	if f.isNew {
		return f.creatable()
	}
	if f.Link {
		return fmt.Errorf("%s is a symlink; name the file it points to", p)
	}
	fi, err := os.Lstat(f.Path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s %w", p, ErrNotFile)
	case fi.Mode().Perm()&0o200 == 0:
		return fmt.Errorf("%s is read-only; make it writable first (chmod u+w)", p)
	case ok && st.Nlink > 1:
		return fmt.Errorf("%s has another hard link, which would keep the keys; edit it by hand", p)
	case ok && int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s belongs to another user; edit it by hand", p)
	}
	if syscall.Access(filepath.Dir(f.Path), 2) != nil { // W_OK
		return fmt.Errorf("the folder of %s is read-only, and replacing the file safely needs it writable (chmod u+w)", p)
	}
	return nil
}

// Write swaps the file's content for data in one step, so a crash leaves
// either the old file or the new one. It keeps the permissions and gives up if
// the file is no longer what was read. No copy is kept: it would hold the keys.
func (f *File) Write(data string) error {
	if err := f.Writable(); err != nil {
		return err
	}
	if f.isNew {
		return f.create(data)
	}
	fi, err := os.Lstat(f.Path)
	if err != nil {
		return err
	}
	// Ctrl-C in here would leave the temporary file behind. A signal that
	// arrives is swallowed: this takes milliseconds and is the last step.
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(c)
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), filepath.Base(f.Path)+tmpMark+"*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Group permissions must keep meaning the same group.
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && fi.Mode().Perm()&0o070 != 0 {
		ti, e := tmp.Stat()
		if err = e; err == nil && ti.Sys().(*syscall.Stat_t).Gid != st.Gid {
			err = tmp.Chown(-1, int(st.Gid))
		}
	}
	if err == nil {
		_, err = tmp.WriteString(data)
	}
	if err = errors.Join(err, tmp.Chmod(fi.Mode().Perm()), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if !f.Same() {
		return fmt.Errorf("%s changed meanwhile, so it was left alone; run this again", project.Printable(f.Path))
	}
	return os.Rename(tmp.Name(), f.Path)
}

// Tidy removes temporary files left beside path by a move that was killed
// before it changed the file. Call it only while no other move is running.
func Tidy(path string) {
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(path)+tmpMark) && e.Type().IsRegular() {
			os.Remove(filepath.Join(filepath.Dir(path), e.Name()))
		}
	}
}

// IsTemp reports whether name is such a leftover.
func IsTemp(name string) bool { return strings.Contains(name, tmpMark) }
