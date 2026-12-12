package fileview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	perFile  = 10  // changes remembered for one file
	allFiles = 300 // and in all
)

// Record is a change ocluso made to a file. Its lines are blanked: it never
// holds a key, nor the file as it was.
type Record struct {
	At     time.Time `json:"at"`
	File   string    `json:"file"`
	What   string    `json:"what"`
	Change *Change   `json:"change"`
}

func prefix(file string) string {
	h := sha256.Sum256([]byte(file))
	return hex.EncodeToString(h[:8]) + "-"
}

// Save keeps a record in dir, and forgets the oldest ones.
func Save(dir string, r Record) error {
	r.Change = r.Change.Trim()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("%s%020d.json", prefix(r.File), r.At.UnixNano())
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		return err
	}
	stamp := func(n string) string { _, s, _ := strings.Cut(n, "-"); return s }
	drop := func(pattern string, keep int) {
		names, _ := filepath.Glob(filepath.Join(dir, pattern))
		sort.Slice(names, func(i, j int) bool { return stamp(filepath.Base(names[i])) > stamp(filepath.Base(names[j])) })
		for _, n := range names[min(keep, len(names)):] {
			os.Remove(n)
		}
	}
	drop(prefix(r.File)+"*.json", perFile)
	drop("*-*.json", allFiles)
	return nil
}

// Records returns the changes remembered for file, the newest first.
func Records(dir, file string) []Record {
	names, _ := filepath.Glob(filepath.Join(dir, prefix(file)+"*.json"))
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := []Record{}
	for _, n := range names {
		var r Record
		if b, err := os.ReadFile(n); err == nil && json.Unmarshal(b, &r) == nil && r.File == file && r.Change != nil {
			out = append(out, r)
		}
	}
	return out
}
