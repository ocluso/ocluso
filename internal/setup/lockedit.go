package setup

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Edits for lock down (package lockdown): a few settings in an agent's JSON
// settings file, changed in place with the user's order and spacing kept, and
// undone one by one, so that what the user changed since stays.

// JSONOp is one change at Path: Set to a value, Remove the member, or Add
// strings to the array there (created when missing). Only one of them.
type JSONOp struct {
	Path   []string
	Set    any
	Remove bool
	Add    []string
}

// JSONUndo says how to undo one JSONOp.
type JSONUndo struct {
	Path  []string        `json:"path"`
	Had   bool            `json:"had,omitempty"`   // the member was there before
	Was   json.RawMessage `json:"was,omitempty"`   // and this was its value
	Now   json.RawMessage `json:"now,omitempty"`   // what the op left (absent: removed)
	Added []string        `json:"added,omitempty"` // an Add: the strings that were not there yet
	Array bool            `json:"array,omitempty"` // an Add
}

// EditJSON applies ops to the JSON object src. created lists the objects
// (dotted paths) it had to make, so that undoing can take them away again.
func EditJSON(src string, ops []JSONOp) (out string, undo []JSONUndo, created []string, err error) {
	d, err := newJdoc(src)
	if err != nil {
		return "", nil, nil, err
	}
	note := func(p string) { created = append(created, p) }
	for _, op := range ops {
		if len(op.Path) == 0 {
			return "", nil, nil, fmt.Errorf("an empty path")
		}
		parent, key := op.Path[:len(op.Path)-1], op.Path[len(op.Path)-1]
		was, had := d.memberValue(parent, key)
		u := JSONUndo{Path: op.Path, Had: had}
		if had {
			u.Was = MarshalJSON(was, "")
		}
		switch {
		case op.Add != nil:
			u.Array = true
			list := []any{}
			if had {
				l, ok := was.([]any)
				if !ok {
					return "", nil, nil, fmt.Errorf("%s is not a list", strings.Join(op.Path, "."))
				}
				list = l
			}
			for _, s := range op.Add {
				if !containsAny(list, s) {
					list = append(list, s)
					u.Added = append(u.Added, s)
				}
			}
			if len(u.Added) == 0 {
				continue
			}
			if err := d.setMember(parent, key, list, note); err != nil {
				return "", nil, nil, err
			}
			u.Now = MarshalJSON(list, "")
		case op.Remove:
			if !had {
				continue
			}
			d.removeMember(parent, key)
		default:
			if had && string(MarshalJSON(was, "")) == string(MarshalJSON(op.Set, "")) {
				continue
			}
			if err := d.setMember(parent, key, op.Set, note); err != nil {
				return "", nil, nil, err
			}
			u.Now = MarshalJSON(op.Set, "")
		}
		undo = append(undo, u)
	}
	return d.src, undo, created, nil
}

// UndoJSON puts back what EditJSON changed, where the value is still what it
// left there: a setting the user changed since keeps the user's value. Added
// strings that are still in their list are taken out. Objects EditJSON made
// go again if they are empty.
func UndoJSON(src string, undo []JSONUndo, created []string) (string, error) {
	d, err := newJdoc(src)
	if err != nil {
		return "", err
	}
	for i := len(undo) - 1; i >= 0; i-- {
		u := undo[i]
		parent, key := u.Path[:len(u.Path)-1], u.Path[len(u.Path)-1]
		cur, has := d.memberValue(parent, key)
		if u.Array {
			l, ok := cur.([]any)
			if !has || !ok {
				continue
			}
			var keep []any
			for _, e := range l {
				if s, ok := e.(string); !ok || !containsStr(u.Added, s) {
					keep = append(keep, e)
				}
			}
			if len(keep) == 0 && !u.Had {
				d.removeMember(parent, key)
			} else if len(keep) != len(l) {
				if keep == nil {
					keep = []any{}
				}
				if err := d.setMember(parent, key, keep, nil); err != nil {
					return "", err
				}
			}
			continue
		}
		same := (u.Now == nil && !has) || (u.Now != nil && has && string(MarshalJSON(cur, "")) == string(u.Now))
		if !same {
			continue // changed since: the user's value stays
		}
		if !u.Had {
			d.removeMember(parent, key)
			continue
		}
		v, err := ParseJSON(u.Was)
		if err != nil {
			return "", err
		}
		if err := d.setMember(parent, key, v, nil); err != nil {
			return "", err
		}
	}
	for i := len(created) - 1; i >= 0; i-- {
		path := strings.Split(created[i], ".")
		if d.isEmptyObj(path...) {
			d.removeMember(path[:len(path)-1], path[len(path)-1])
		}
	}
	return d.src, nil
}

// JSONAt is the value at path in the JSON object src, as ParseJSON gives it.
func JSONAt(src string, path ...string) (any, bool, error) {
	d, err := newJdoc(src)
	if err != nil {
		return nil, false, err
	}
	if len(path) == 0 {
		return nil, false, fmt.Errorf("an empty path")
	}
	v, ok := d.memberValue(path[:len(path)-1], path[len(path)-1])
	return v, ok, nil
}

// ParseTOMLDoc reads a TOML document (Codex's config.toml) with the reader
// setup uses; anything it doesn't understand is an error.
func ParseTOMLDoc(src string) (*Obj, error) {
	o, _, err := parseTOML(src)
	return o, err
}

// Diff is the unified diff setup shows for a change of the file at path.
func Diff(path, before, after string, existed bool) string {
	return unifiedDiff(path, before, after, existed)
}

func containsAny(l []any, s string) bool {
	for _, e := range l {
		if e == s {
			return true
		}
	}
	return false
}

func containsStr(l []string, s string) bool {
	for _, e := range l {
		if e == s {
			return true
		}
	}
	return false
}
