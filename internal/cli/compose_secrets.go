package cli

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Compose secrets. A key in a service's environment: is in the container's
// configuration, and `docker inspect` shows it for as long as the container
// exists, also once it is stopped. Compose can hand the key over as the file
// /run/secrets/NAME instead, made from one of its own variables:
//
//	secrets:
//	  db_postgres_password:
//	    environment: DB_POSTGRES_PASSWORD
//
// That needs Docker Compose 2.6.1 or later, and a program that reads the file.
// convert only proposes it, with the exact lines; the user edits the file.

// composeSecret is one key that could be a Compose secret.
type composeSecret struct {
	Service string `json:"service"`
	Var     string `json:"var"`                // in the container's environment now
	From    string `json:"from"`               // the variable ocluso sets for docker
	Secret  string `json:"secret,omitempty"`   // the file is /run/secrets/Secret
	FileVar string `json:"file_var,omitempty"` // the image's own variable for that file
	Image   string `json:"image,omitempty"`
	Built   bool   `json:"built,omitempty"` // built from this project, so its code is the user's
	Why     string `json:"why,omitempty"`   // why it isn't offered
	line    int
}

// imageFileVars are the official images' variables that can be read from a
// file instead: NAME_FILE=/run/secrets/... Only keys, and only those their
// documentation lists (hub.docker.com/_/postgres and the like, and MariaDB's
// own list of _FILE variables).
var imageFileVars = map[string][]string{
	"postgres": {"POSTGRES_PASSWORD"},
	"mysql":    {"MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD"},
	"mariadb":  {"MARIADB_ROOT_PASSWORD", "MARIADB_PASSWORD"},
	"mongo":    {"MONGO_INITDB_ROOT_PASSWORD"},
}

// officialImage returns the name of an official Docker Hub image ("postgres"
// for postgres:16 or docker.io/library/postgres), or "".
func officialImage(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, "${} ") {
		return ""
	}
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		ref = strings.TrimPrefix(ref, p)
	}
	ref = strings.TrimPrefix(ref, "library/")
	if strings.Contains(ref, "/") {
		return ""
	}
	return ref
}

// composeSecrets lists the keys that a container gets in its environment
// from one of ocluso's variables: those planned (vars, by entry), and those
// approved before (linked: variable -> token).
func (d *configDoc) composeSecrets(vars map[int]string, linked map[string]string) []*composeSecret {
	if d.kind != kindCompose {
		return nil
	}
	attr := map[string]string{} // path -> text, for the services' own settings
	taken := map[string]bool{}  // secrets the file has already
	lines := strings.Split(d.file.Src, "\n")
	for _, v := range d.conf.Values {
		text := v.Text
		if v.Problem != "" && v.Line <= len(lines) { // read_only: true
			_, text, _ = strings.Cut(lines[v.Line-1], ":")
			text = strings.TrimSpace(text)
		}
		if _, ok := attr[v.Path]; !ok {
			attr[v.Path] = text
		}
		if rest, ok := strings.CutPrefix(v.Path, "secrets."); ok {
			name, _, _ := strings.Cut(rest, ".")
			taken[name] = true
		}
	}
	built := func(s string) bool {
		for p := range attr {
			if p == "services."+s+".build" || strings.HasPrefix(p, "services."+s+".build.") {
				return true
			}
		}
		return false
	}
	var out []*composeSecret
	named := map[string]string{} // variable -> secret
	for i, v := range d.conf.Values {
		s, k, val, ok := composeEntry(v)
		if !ok {
			continue
		}
		from := vars[i]
		if m := onlyVarRe.FindStringSubmatch(val); from == "" && m != nil && linked[m[1]] != "" {
			from = m[1]
		}
		if from == "" {
			continue
		}
		cs := &composeSecret{Service: s, Var: k, From: from, Image: attr["services."+s+".image"], Built: built(s), line: v.Line}
		img := officialImage(cs.Image)
		switch {
		case strings.EqualFold(attr["services."+s+".read_only"], "true"):
			cs.Why = "runs read_only, and Compose can't write " + k + " into such a container as a file"
		case cs.Built:
		case contains(imageFileVars[img], k):
			cs.FileVar = k + "_FILE"
		case cs.Image == "":
			cs.Why = "has no image or build: here, so ocluso can't tell what reads " + k
		default:
			cs.Why = "uses the image " + printable(cs.Image) + ", and ocluso doesn't know whether that can read " + k + " from a file (see its documentation)"
		}
		if cs.Why == "" {
			if cs.Secret = named[from]; cs.Secret == "" {
				base := strings.ToLower(from)
				cs.Secret = base
				for n := 2; taken[cs.Secret]; n++ {
					cs.Secret = fmt.Sprintf("%s_%d", base, n)
				}
				named[from], taken[cs.Secret] = cs.Secret, true
			}
		}
		out = append(out, cs)
	}
	return out
}

// composeSecretYAML is what the file would say, for the offered ones. Only
// the lines to add or change; the user merges them in.
func composeSecretYAML(list []*composeSecret) string {
	var b strings.Builder
	var services []string
	by := map[string][]*composeSecret{}
	for _, cs := range list {
		if cs.Secret == "" {
			continue
		}
		if by[cs.Service] == nil {
			services = append(services, cs.Service)
		}
		by[cs.Service] = append(by[cs.Service], cs)
	}
	if len(services) == 0 {
		return ""
	}
	b.WriteString("services:\n")
	from := map[string]string{}
	for _, s := range services {
		fmt.Fprintf(&b, "  %s:\n", yamlName(s))
		env := false
		for _, cs := range by[s] {
			if cs.FileVar == "" {
				continue
			}
			if !env {
				b.WriteString("    environment:\n")
				env = true
			}
			fmt.Fprintf(&b, "      %s: /run/secrets/%s   # instead of %s\n", cs.FileVar, cs.Secret, cs.Var)
		}
		b.WriteString("    secrets:\n")
		listed := map[string]bool{}
		for _, cs := range by[s] {
			if !listed[cs.Secret] {
				listed[cs.Secret] = true
				fmt.Fprintf(&b, "      - %s\n", cs.Secret)
			}
			from[cs.Secret] = cs.From
		}
	}
	b.WriteString("secrets:\n")
	var names []string
	for n := range from {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "  %s:\n    environment: %s\n", n, from[n])
	}
	return b.String()
}

var plainYAMLName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func yamlName(s string) string {
	if plainYAMLName.MatchString(s) {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// printComposeSecrets offers Compose secrets for the keys that containers get
// in their environment.
func (a *App) printComposeSecrets(pl *configPlan) {
	for _, cc := range pl.Files {
		if len(cc.Secrets) == 0 {
			continue
		}
		yaml := composeSecretYAML(cc.Secrets)
		if yaml == "" {
			continue
		}
		a.printf("\n%s can hand a key to a container as a file instead, /run/secrets/NAME, which `docker inspect`\n"+
			"doesn't show (a Compose secret; Docker Compose 2.6.1 or later). Whoever can use docker here can still\n"+
			"read the file in the container. ocluso leaves this change to you:\n", shown(cc.File))
		var out []string
		for _, cs := range cc.Secrets {
			switch {
			case cs.Secret == "":
				a.printf("  %s: %s. It stays in the environment.\n", printable(cs.Service), cs.Why)
				continue
			case cs.FileVar != "":
				a.printf("  %s: the %s image can read %s from the file that %s names.\n", printable(cs.Service), officialImage(cs.Image), cs.Var, cs.FileVar)
			default:
				a.printf("  %s: is built here (build:), so your code would have to read /run/secrets/%s instead of $%s.\n", printable(cs.Service), cs.Secret, cs.Var)
			}
			out = append(out, printable(cs.Service)+": "+cs.Var)
		}
		a.printf("\n  To use it, take %s out of environment:, and merge these lines into the file:\n\n", strings.Join(out, ", "))
		for _, l := range strings.Split(strings.TrimSuffix(yaml, "\n"), "\n") {
			a.printf("    %s\n", l)
		}
		a.printf("\n  Then approve it again:  ocluso trust %s\n", typedPath(cc.File))
	}
}
