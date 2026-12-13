package agent

import "path/filepath"

// Of looks at another process: the AI agent it belongs to, if any, and its
// command line.
func Of(pid int) (name string, argv []string) {
	p, ok := inspect(pid)
	if !ok {
		return "", nil
	}
	if ignoreParents() {
		return "", p.argv
	}
	// As in DetectAll: a variable can't turn one known agent into another.
	_, a := DetectEnv(func(k string) string { v, _ := (&Parent{env: p.env}).Getenv(k); return v })
	if f := findParent(pid, inspect); f != nil && (a == "" || known(a)) {
		return f.Agent, p.argv
	}
	return a, p.argv
}

// Program returns the path of a process's program and its arguments.
func Program(pid int) (exe string, argv []string) {
	p, _ := inspect(pid)
	return p.exe, p.argv
}

// EnvOf returns a variable of another process, as far as the system shows it.
func EnvOf(pid int, name string) string {
	p, _ := inspect(pid)
	v, _ := (&Parent{env: p.env}).Getenv(name)
	return v
}

// Ancestor returns the nearest process called name, from pid upwards, or 0.
func Ancestor(pid int, name string) int {
	for range 10 {
		p, ok := inspect(pid)
		if !ok || pid <= 1 {
			return 0
		}
		if filepath.Base(p.exe) == name {
			return pid
		}
		pid = p.parent
	}
	return 0
}

// Process returns the AI agent's own process at or above pid, or 0: the
// program that asks the model, not a shell it started.
func Process(pid int) int {
	if ignoreParents() {
		return 0
	}
	for range 40 {
		if pid <= 1 {
			return 0
		}
		p, ok := inspect(pid)
		if !ok {
			return 0
		}
		if agentName(p) != "" {
			return pid
		}
		pid = p.parent
	}
	return 0
}
