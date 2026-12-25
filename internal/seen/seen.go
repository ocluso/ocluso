// Package seen searches the conversations AI agents save on this machine for
// stored values. It only reads, and never returns or logs any content.
package seen

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/redact"
)

// File is one saved conversation, or one app's store of them.
type File struct {
	Agent string
	Path  string
	Size  int64
	mod   time.Time
	lines bool // one JSON record per line
}

// Files lists the saved conversations under home, and the places that could
// not be looked at.
func Files(home string) (out []File, unread []string) {
	visited := map[string]bool{}
	failed := func(p string, err error) {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			unread = append(unread, p)
		}
	}
	// Folders are often links, to a synced folder for example.
	var add func(agent, root string, lines bool, ok func(string) bool)
	add = func(agent, root string, lines bool, ok func(string) bool) {
		real, err := filepath.EvalSymlinks(root)
		if err != nil {
			if _, lerr := os.Lstat(root); lerr == nil { // a link to a disk that is not there
				unread = append(unread, root)
			} else {
				failed(root, lerr)
			}
			return
		}
		if h, err := filepath.EvalSymlinks(home); err == nil && strings.HasPrefix(h+"/", strings.TrimSuffix(real, "/")+"/") {
			unread = append(unread, root) // a link to the whole home folder or disk
			return
		}
		filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				failed(p, err)
				return nil
			}
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				fi, err := os.Stat(p)
				if err != nil && agent != "Cursor" { // a link to a disk that is not there, or a shut folder
					unread = append(unread, p)
				}
				if err == nil && (fi.IsDir() || ok(p)) {
					add(agent, p, lines, func(q string) bool { return !fi.IsDir() || ok(q) })
				}
				return nil
			case d.IsDir():
				if visited[p] {
					return fs.SkipDir
				}
				visited[p] = true
				return nil
			case !d.Type().IsRegular() || !ok(p) || visited[p]:
				return nil
			}
			visited[p] = true
			fi, err := d.Info()
			if err != nil {
				failed(p, err)
			} else if fi.Size() > 0 {
				out = append(out, File{agent, p, fi.Size(), fi.ModTime(), lines})
			}
			return nil
		})
	}
	ext := func(es ...string) func(string) bool {
		return func(p string) bool {
			for _, e := range es {
				if strings.HasSuffix(p, e) {
					return true
				}
			}
			return false
		}
	}
	h := func(p ...string) string { return filepath.Join(append([]string{home}, p...)...) }
	// Both agents can keep their files elsewhere. The usual place may still
	// hold older ones.
	for _, dir := range []string{h(".claude"), os.Getenv("CLAUDE_CONFIG_DIR")} {
		if dir != "" {
			add("Claude Code", filepath.Join(dir, "projects"), true, ext(".jsonl", ".txt"))
			add("Claude Code", filepath.Join(dir, "history.jsonl"), true, ext(""))
		}
	}
	for _, dir := range []string{h(".codex"), os.Getenv("CODEX_HOME")} {
		if dir != "" {
			add("Codex", filepath.Join(dir, "sessions"), true, ext(".jsonl"))
			add("Codex", filepath.Join(dir, "archived_sessions"), true, ext(".jsonl"))
			add("Codex", filepath.Join(dir, "history.jsonl"), true, ext(""))
		}
	}
	add("Gemini CLI", h(".gemini", "tmp"), false, ext(".json", ".jsonl"))
	for _, base := range []string{h("Library", "Application Support", "Cursor", "User"), h(".config", "Cursor", "User")} {
		add("Cursor", filepath.Join(base, "globalStorage"), false, ext("state.vscdb", "state.vscdb-wal"))
		add("Cursor", filepath.Join(base, "workspaceStorage"), false, ext("state.vscdb", "state.vscdb-wal"))
	}
	return out, unread
}

// Hit says that a value is in a saved conversation.
type Hit struct {
	Token  string     `json:"token"`
	Agent  string     `json:"agent"`
	Path   string     `json:"path"`
	Folder string     `json:"folder,omitempty"` // where the agent was working
	Last   *time.Time `json:"last,omitempty"`   // when it was last seen there; unknown for Cursor
}

type needle struct {
	token string
	b     []byte
}

// Search looks for the values in files. Files that can't be read are returned.
func Search(files []File, secrets []redact.Secret) (hits []Hit, unread []string) {
	var ns []needle
	longest := 0
	for _, s := range secrets {
		for _, f := range redact.Forms(s) {
			ns = append(ns, needle{s.Name, f})
			longest = max(longest, len(f))
		}
	}
	if len(ns) == 0 {
		return nil, nil
	}
	// Biggest first, so one huge file doesn't run alone at the end.
	files = append([]File{}, files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Size > files[j].Size })
	var mu sync.Mutex
	var wg sync.WaitGroup
	work := make(chan File)
	for range min(8, runtime.NumCPU()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4<<20+longest)
			for f := range work {
				found, err := scan(f.Path, ns, longest, buf)
				var hs []Hit
				if err == nil && len(found) > 0 {
					hs = locate(f, ns, found)
				}
				mu.Lock()
				hits = append(hits, hs...)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					unread = append(unread, f.Path)
				}
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		work <- f
	}
	close(work)
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].Path+hits[i].Token < hits[j].Path+hits[j].Token })
	sort.Strings(unread)
	return hits, unread
}

// scan reports which tokens occur anywhere in the file.
func scan(path string, ns []needle, longest int, buf []byte) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	found := map[string]bool{}
	keep := 0 // bytes carried over, so a value across two reads is found
	for {
		n, err := io.ReadFull(f, buf[keep:])
		data := buf[:keep+n]
		for _, x := range ns {
			if !found[x.token] && bytes.Contains(data, x.b) {
				found[x.token] = true
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return found, nil
		}
		if err != nil {
			return found, err
		}
		keep = copy(buf, data[len(data)-min(longest, len(data)):])
	}
}

// record is what a saved line says about itself. Only its own fields count:
// the same words inside the conversation can be anything, even a key.
type record struct {
	folder string
	at     time.Time
}

func parseRecord(line []byte) (r record) {
	var top, inner map[string]json.RawMessage
	if json.Unmarshal(line, &top) != nil {
		return r
	}
	str := func(m map[string]json.RawMessage, k string) (s string) {
		json.Unmarshal(m[k], &s)
		return s
	}
	places := []string{str(top, "cwd"), str(top, "project")}
	if t := str(top, "type"); t == "session_meta" || t == "turn_context" { // Codex
		json.Unmarshal(top["payload"], &inner)
		places = append(places, str(inner, "cwd"))
	}
	for _, p := range places {
		if filepath.IsAbs(p) && len(p) < 1024 && r.folder == "" {
			r.folder = p
		}
	}
	for _, k := range []string{"timestamp", "ts"} {
		if t, ok := parseStamp(str(top, k), string(top[k])); ok {
			r.at = t
			break
		}
	}
	return r
}

// locate finds when and in which folder the tokens appear.
func locate(f File, ns []needle, found map[string]bool) []Hit {
	at := map[string]*Hit{}
	for t := range found {
		at[t] = &Hit{Token: t, Agent: f.Agent, Path: f.Path}
	}
	if fh, err := os.Open(f.Path); err == nil && f.lines {
		defer fh.Close()
		r := bufio.NewReaderSize(fh, 1<<20)
		folder := ""
		for {
			line, err := r.ReadBytes('\n')
			var found []*Hit
			for _, x := range ns {
				if h := at[x.token]; h != nil && bytes.Contains(line, x.b) {
					found = append(found, h)
				}
			}
			if len(found) > 0 || folder == "" || bytes.Contains(line, []byte(`"turn_context"`)) {
				r := parseRecord(line)
				if r.folder != "" {
					folder = r.folder
				}
				for _, h := range found {
					h.Folder = folder
					if ts := r.at; !ts.IsZero() && (h.Last == nil || ts.After(*h.Last)) {
						h.Last = &ts
					}
				}
			}
			if err != nil {
				break
			}
		}
	}
	var out []Hit
	for _, h := range at {
		if h.Last == nil && f.Agent != "Cursor" {
			m := f.mod
			h.Last = &m
		}
		out = append(out, *h)
	}
	return out
}

// parseStamp reads a time written as text, or as seconds or milliseconds.
func parseStamp(text, num string) (time.Time, bool) {
	if text != "" {
		t, err := time.Parse(time.RFC3339, text)
		return t, err == nil
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || len(num) < 10 || len(num) > 13 {
		return time.Time{}, false
	}
	if len(num) > 11 {
		return time.UnixMilli(n), true
	}
	return time.Unix(n, 0), true
}
