package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/dotenv"
)

// A folder's keys are for the program that works in that folder. Many
// programs take another folder as an option (npm --prefix, tofu -chdir), and
// then the keys of the current one would go to somebody else's code.

// workDir returns the folder cmd will work in. why is set if that can't be told.
func workDir(cmd string, args []string) (dir, why string) {
	var names string // options whose value is a folder
	switch cmd {
	case "tofu", "terraform":
		for _, w := range args {
			if d, ok := cutFlag(w, "chdir"); ok {
				return physical(d), ""
			}
			if !strings.HasPrefix(w, "-") {
				break
			}
		}
		return physical("."), ""
	case "npm", "npx":
		names = " C prefix "
	case "pnpm", "pnpx":
		names = " C dir prefix "
	case "yarn":
		names = " cwd "
		if len(args) > 0 && strings.Contains(args[0], "/") && !strings.HasPrefix(args[0], "-") { // yarn ./other install
			return physical(args[0]), ""
		}
	case "bun", "bunx":
		names = " cwd "
	case "uv", "uvx":
		names = " directory project "
	case "poetry":
		names = " C directory P project "
	case "docker", "docker-compose":
		names = " project-directory "
	default:
		return physical("."), ""
	}
	dir = physical(".")
	given := false
	for i, w := range args {
		if w == "--" {
			break
		}
		if !strings.HasPrefix(w, "-") {
			continue
		}
		name, val, has := strings.Cut(strings.TrimLeft(w, "-"), "=")
		if (cmd == "npm" || cmd == "npx") && len(name) >= 5 {
			if strings.HasPrefix("prefix", name) { // npm takes one dash for two, and the start of a word for the whole
				name = "prefix"
			}
		}
		short := len(name) > 1 && !strings.HasPrefix(w, "--") && (name[0] == 'C' || name[0] == 'P') && strings.Contains(names, " "+name[:1]+" ")
		if short { // -Cother
			name, val, has = name[:1], name[1:]+strings.TrimPrefix(w, "-"+name), true
		}
		if !strings.Contains(names, " "+name+" ") {
			continue
		}
		if !has {
			if i+1 >= len(args) {
				return dir, "its options can't be followed"
			}
			val = args[i+1]
		}
		dir, given = physical(strings.TrimPrefix(val, "=")), true
	}
	if cmd == "docker-compose" || cmd == "docker" && (contains(args, "compose") || contains(args, "stack")) {
		for i, f := range composeArgs(args, ".") {
			d := physical(filepath.Dir(f))
			// Several files of one project are fine, wherever in it they are.
			if f == "-" || strings.Contains(f, "://") || (i > 0 || given) && envDir(d) != envDir(dir) {
				return dir, "it uses " + printable(f) + ", in another place"
			}
			if i == 0 && !given {
				dir = d
			}
		}
	}
	return dir, ""
}

func cutFlag(w, name string) (string, bool) {
	return strings.CutPrefix(strings.TrimPrefix(strings.TrimPrefix(w, "-"), "-"), name+"=")
}

// --- Docker Compose -----------------------------------------------------------------

// composeArgs returns the files named with -f (docker stack: -c), or in
// $COMPOSE_FILE, which Compose also takes from .env.
func composeArgs(args []string, dirs ...string) []string {
	var out []string
	opts := []string{"--file", "-f"}
	if contains(args, "stack") {
		opts = []string{"--compose-file", "-c"}
	}
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		w := args[i]
		val, ok := "", false
		for _, f := range opts {
			switch {
			case w == f && i+1 < len(args):
				i++
				val, ok = args[i], true
			case strings.HasPrefix(w, f+"="):
				val, ok = w[len(f)+1:], true
			case len(f) == 2 && strings.HasPrefix(w, f) && len(w) > 2:
				val, ok = w[2:], true
			}
		}
		if ok {
			out = append(out, val)
			continue
		}
		// After the subcommand -f means other things: compose logs -f, rm -f.
		if contains([]string{"up", "down", "logs", "rm", "run", "exec", "build", "ps", "kill", "pull", "push", "config", "convert", "start", "stop", "restart", "create", "images", "top", "port", "cp", "watch"}, w) {
			break
		}
	}
	if len(out) > 0 {
		return out
	}
	list, sep := os.Getenv("COMPOSE_FILE"), os.Getenv("COMPOSE_PATH_SEPARATOR")
	for _, dir := range dirs {
		if list != "" {
			break
		}
		if f, err := dotenv.Load(filepath.Join(dir, ".env")); err == nil {
			for _, e := range f.Entries {
				switch e.Var {
				case "COMPOSE_FILE":
					list = firstNonEmpty(e.Value, "-") // "-": set in a way we can't read
				case "COMPOSE_PATH_SEPARATOR":
					sep = firstNonEmpty(sep, e.Value)
				}
			}
		}
	}
	if list == "" {
		return nil
	}
	return strings.Split(list, firstNonEmpty(sep, ":"))
}
