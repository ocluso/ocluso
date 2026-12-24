package sources

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

// A place is where a team keeps several keys in a manager: a folder in Vault,
// a prefix in AWS, a project in Google Cloud, a vault in Azure, a config in
// Doppler, a folder in Infisical. It is written like a reference without the
// key's own name: vault://secret/team.
//
// Ocluso lists what is kept at a place to find a project's keys by name, and
// makes a new secret there when asked to keep a key in that manager. Listing
// asks for names only wherever the tool can do that. Where it can't (Vault's
// fields, a JSON secret in AWS, Infisical), the values pass through the JSON
// reader, which has no field to put them in, and are never kept or returned.

type keyPlace struct {
	// child is the reference of a key called name that ocluso makes here.
	child func(name string) (string, error)
	// list returns what is kept here, and what could not be looked at.
	list func(x *tx) (items []Item, unread []string, err error)
}

var places = map[string]func(rest string) (*keyPlace, error){
	// https://developer.hashicorp.com/vault/docs/commands/kv/list
	"vault": vaultPlace,
	// https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/list-secrets.html
	"aws-sm": awsSMPlace,
	// https://docs.aws.amazon.com/cli/latest/reference/ssm/describe-parameters.html
	"aws-ssm": ssmPlace,
	// gcloud secrets list: "only returns the secret's names, not their secret data"
	"gcp-sm": gcpPlace,
	// https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-list
	"azure-kv": azurePlace,
	// https://docs.doppler.com/docs/accessing-secrets (--only-names)
	"doppler": dopplerPlace,
	// https://infisical.com/docs/cli/commands/secrets
	"infisical": infisicalPlace,
}

// PlaceExamples shows how a place is written, for each manager that has them.
var PlaceExamples = map[string]string{
	"vault": "vault://secret/team", "aws-sm": "aws-sm://team/prod?region=eu-west-1", "aws-ssm": "aws-ssm://team/prod?region=eu-west-1",
	"gcp-sm": "gcp-sm://my-project", "azure-kv": "azure-kv://my-vault", "doppler": "doppler://backend/prd", "infisical": "infisical://PROJECT-ID/prod",
}

const maxListed = 500 // more keys than this in one place are not looked at

func parsePlace(loc string) (*Source, *keyPlace, error) {
	scheme, rest, ok := strings.Cut(loc, "://")
	s := ByID(scheme)
	if !ok || s == nil {
		return nil, nil, errors.New("that is not a place in a secret manager ocluso knows. It is written like " + PlaceExamples["vault"] + " or " + PlaceExamples["aws-sm"])
	}
	f := places[s.ID]
	if f == nil {
		return nil, nil, errors.New("ocluso can't look through " + s.Name + " this way; give each key its own reference with: ocluso add NAME --from REFERENCE")
	}
	if len(loc) > 500 {
		return nil, nil, errors.New("that is too long")
	}
	p, err := f(rest)
	if err != nil {
		return nil, nil, errors.New("that is not a place in " + s.Name + ": " + err.Error() + " (example: " + PlaceExamples[s.ID] + ")")
	}
	return s, p, nil
}

// At checks a place and returns its manager. It is safe for text from a
// stranger, and runs nothing.
func At(loc string) (*Source, error) {
	s, _, err := parsePlace(loc)
	return s, err
}

// Child returns the reference that a key called name gets when ocluso keeps
// it at loc. It runs nothing.
func Child(loc, name string) (string, error) {
	s, p, err := parsePlace(loc)
	if err != nil {
		return "", err
	}
	if !nameRe.MatchString(name) { // one name, never a path or an option
		return "", errors.New(s.Name + " can't keep a key under that name")
	}
	ref, err := p.child(name)
	if err != nil {
		return "", err
	}
	if got, err := Parse(ref); err != nil || got != s {
		return "", errors.New(s.Name + " can't keep a key under that name")
	}
	return ref, nil
}

// FindAt matches variable names to what is kept at a place, like Find does
// for a 1Password vault. It can start the manager's tool several times. Call
// it only when a person is waiting.
func FindAt(loc string, wanted []string, o Options) (*Matches, error) {
	s, p, err := parsePlace(loc)
	if err != nil {
		return nil, err
	}
	items, unread, err := p.list(&tx{s: s, o: o, names: words(loc)})
	if err != nil {
		return nil, err
	}
	m := matchAll(wanted, items, func(_ int, f Field) string { return f.Ref })
	m.Unread = unread
	return m, nil
}

// named is a secret that holds one value and is known by its name.
func named(s *Source, title, ref string) (Item, bool) {
	if got, err := Parse(ref); err != nil || got != s {
		return Item{}, false
	}
	return Item{Title: label(title), Fields: []Field{{Concealed: true, Ref: ref}}}, true
}

// fielded is a secret with named fields. ref gives a field's reference.
func fielded(s *Source, title string, fields []string, ref func(field string) string) Item {
	it := Item{Title: label(title)}
	sort.Strings(fields)
	for _, f := range fields {
		r := ref(f)
		if got, err := Parse(r); err == nil && got == s {
			it.Fields = append(it.Fields, Field{Label: label(f), Concealed: true, Ref: r, builtin: common[normal(f)]})
		}
	}
	return it
}

// leaf is the last part of a name with folders.
func leaf(name string) string { return name[strings.LastIndexByte(name, '/')+1:] }

// query splits ?region=…&profile=… off, and returns it with its ?.
func query(rest string) (base, q string) {
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		return rest[:i], rest[i:]
	}
	return rest, ""
}

func kindOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// textual notes that a member holds text or a number, without keeping it.
type textual bool

func (t *textual) UnmarshalJSON(b []byte) error {
	*t = len(b) > 2 && b[0] == '"' || len(b) > 0 && (b[0] == '-' || b[0] >= '0' && b[0] <= '9')
	return nil
}

// textKeys returns the members of a JSON object that hold text or a number.
// The values themselves are not kept.
func textKeys(obj []byte) (keys []string, object bool) {
	var m map[string]textual
	if json.Unmarshal(obj, &m) != nil || m == nil {
		return nil, false
	}
	for k, ok := range m {
		if ok {
			keys = append(keys, k)
		}
	}
	return keys, true
}

func vaultPlace(rest string) (*keyPlace, error) {
	if _, err := parts(rest, wordRe, 1, 62); err != nil {
		return nil, err
	}
	fields := func(x *tx, path string) ([]string, error) {
		out, err := x.run(&call{args: []string{"kv", "get", "-format=json", path}}, nil)
		if err != nil {
			return nil, err
		}
		var r struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(out, &r) != nil {
			return nil, errUnexpected
		}
		// KV version 2 wraps the fields: data.data, next to data.metadata.
		if inner, ok := r.Data["data"]; ok && len(r.Data) == 2 && len(r.Data["metadata"]) > 0 && r.Data["metadata"][0] == '{' {
			fs, _ := textKeys(inner)
			return fs, nil
		}
		b, _ := json.Marshal(r.Data)
		fs, _ := textKeys(b)
		return fs, nil
	}
	item := func(path string, fs []string) Item {
		return fielded(ByID("vault"), leaf(path), fs, func(f string) string { return "vault://" + path + "#" + f })
	}
	return &keyPlace{
		child: func(name string) (string, error) { return "vault://" + rest + "/" + name + "#value", nil },
		list: func(x *tx) ([]Item, []string, error) {
			var items []Item
			var unread []string
			// The place may be one secret whose fields are the keys, a folder
			// of secrets, or both.
			fs, gerr := fields(x, rest)
			if Passing(gerr) {
				return nil, nil, gerr
			}
			if gerr == nil {
				items = append(items, item(rest, fs))
			}
			// For a folder that is not there, vault prints {} and fails without a word.
			out, lerr := x.run(&call{args: []string{"kv", "list", "-format=json", rest}, none: func(out []byte, stderr string) bool {
				o := strings.TrimSpace(string(out))
				return strings.TrimSpace(stderr) == "" && (o == "" || o == "{}")
			}}, nil)
			var names []string
			if lerr == nil && len(strings.TrimSpace(string(out))) > 0 && json.Unmarshal(out, &names) != nil {
				return nil, nil, errUnexpected
			}
			switch {
			case gerr != nil && lerr != nil && kindOf(lerr) != NotFound:
				return nil, nil, lerr
			case gerr != nil && lerr != nil && kindOf(gerr) != NotFound:
				return nil, nil, gerr
			case gerr != nil && lerr != nil:
				return nil, nil, &Error{NotFound, "nothing is kept there"}
			}
			for i, n := range names {
				if strings.HasSuffix(n, "/") { // a folder: not looked into
					continue
				}
				if i >= maxListed || !wordRe.MatchString(n) {
					unread = append(unread, label(n))
					continue
				}
				fs, err := fields(x, rest+"/"+n)
				if Passing(err) {
					return nil, nil, err
				}
				if err != nil {
					unread = append(unread, label(n))
					continue
				}
				items = append(items, item(rest+"/"+n, fs))
			}
			return items, unread, nil
		},
	}, nil
}

// awsListed reads a list answer of the AWS CLI: names under key, and whether
// there were more than asked for.
func awsListed(out []byte, key string) (names []string, more bool, err error) {
	var r map[string]json.RawMessage
	var list []struct{ Name string }
	if json.Unmarshal(out, &r) != nil || len(r[key]) > 0 && json.Unmarshal(r[key], &list) != nil {
		return nil, false, errUnexpected
	}
	for _, x := range list {
		names = append(names, x.Name)
	}
	return names, len(r["NextToken"]) > 0, nil
}

const tooMany = "more than 500 are kept there; the rest were not looked at"

func awsSMPlace(rest string) (*keyPlace, error) {
	prefix, q := query(rest)
	if !awsNameRe.MatchString(prefix) || strings.HasSuffix(prefix, "/") {
		return nil, errors.New("it needs a name, or the start of the names, without a / at the end")
	}
	// The filter as JSON: the short form would split a name at , and =.
	c, err := awsCall(rest, func(n string) []string {
		return []string{"secretsmanager", "list-secrets", "--filters", `[{"Key":"name","Values":["` + n + `"]}]`, "--max-items", "500"}
	}, nil)
	if err != nil {
		return nil, err
	}
	sm := ByID("aws-sm")
	return &keyPlace{
		child: func(name string) (string, error) { return "aws-sm://" + prefix + "/" + name + q, nil },
		list: func(x *tx) ([]Item, []string, error) {
			out, err := x.run(c, nil)
			if err != nil {
				return nil, nil, err
			}
			names, more, err := awsListed(out, "SecretList")
			if err != nil {
				return nil, nil, err
			}
			var items []Item
			var unread []string
			if more {
				unread = append(unread, tooMany)
			}
			for _, n := range names {
				ref := "aws-sm://" + n + q
				if n != prefix { // known by its name
					if it, ok := named(sm, leaf(n), ref); ok {
						items = append(items, it)
					} else {
						unread = append(unread, label(n))
					}
					continue
				}
				// The place itself is a secret: its fields may be the keys.
				g, err := parseAWSSecret(n + q)
				if err != nil {
					unread = append(unread, label(n))
					continue
				}
				out, err := x.run(g, nil)
				if Passing(err) {
					return nil, nil, err
				}
				whole, serr := "", err
				if err == nil {
					whole, serr = awsSecretString(out)
				}
				if serr != nil {
					unread = append(unread, label(n))
					continue
				}
				if fs, object := textKeys([]byte(whole)); object {
					items = append(items, fielded(sm, leaf(n), fs, func(f string) string { return "aws-sm://" + n + "#" + f + q }))
				} else if it, ok := named(sm, leaf(n), ref); ok {
					items = append(items, it)
				}
			}
			return items, unread, nil
		},
	}, nil
}

var ssmPathRe = regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*$`)

func ssmPlace(rest string) (*keyPlace, error) {
	path, q := query(rest)
	if !ssmPathRe.MatchString(path) {
		return nil, errors.New("it needs the path the parameters are under")
	}
	path = "/" + strings.TrimPrefix(path, "/")
	c, err := awsCall(rest, func(string) []string {
		return []string{"ssm", "describe-parameters", "--parameter-filters", `[{"Key":"Path","Option":"OneLevel","Values":["` + path + `"]}]`, "--max-items", "500"}
	}, nil)
	if err != nil {
		return nil, err
	}
	return &keyPlace{
		child: func(name string) (string, error) { return "aws-ssm://" + path[1:] + "/" + name + q, nil },
		list: func(x *tx) ([]Item, []string, error) {
			out, err := x.run(c, nil)
			if err != nil {
				return nil, nil, err
			}
			names, more, err := awsListed(out, "Parameters")
			if err != nil {
				return nil, nil, err
			}
			var items []Item
			var unread []string
			if more {
				unread = append(unread, tooMany)
			}
			for _, n := range names {
				// describe-parameters gives no values. A reference adds the
				// first / back itself when the name has a folder.
				if it, ok := named(ByID("aws-ssm"), leaf(n), "aws-ssm://"+strings.TrimPrefix(n, "/")+q); ok && strings.HasPrefix(n, path+"/") {
					items = append(items, it)
				} else {
					unread = append(unread, label(n))
				}
			}
			return items, unread, nil
		},
	}, nil
}

var gcpNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

func gcpPlace(rest string) (*keyPlace, error) {
	if !projectRe.MatchString(rest) {
		return nil, errors.New("it needs the project's ID")
	}
	return &keyPlace{
		child: func(name string) (string, error) {
			if !gcpNameRe.MatchString(name) {
				return "", errors.New("Google Secret Manager takes letters, digits, - and _ in a name; rename the key or keep it elsewhere")
			}
			return "gcp-sm://" + rest + "/" + name, nil
		},
		list: func(x *tx) ([]Item, []string, error) {
			out, err := x.run(&call{args: []string{"secrets", "list", "--project=" + rest, "--format=value(name)", "--limit=500", "--quiet"}}, nil)
			if err != nil {
				return nil, nil, err
			}
			var items []Item
			var unread []string
			for _, n := range strings.Fields(string(out)) {
				n = leaf(n) // projects/123/secrets/NAME
				if it, ok := named(ByID("gcp-sm"), n, "gcp-sm://"+rest+"/"+n); ok {
					items = append(items, it)
				} else {
					unread = append(unread, label(n))
				}
			}
			return items, unread, nil
		},
	}, nil
}

func azurePlace(rest string) (*keyPlace, error) {
	if !plainRe.MatchString(rest) {
		return nil, errors.New("it needs the name of the key vault")
	}
	return &keyPlace{
		child: func(name string) (string, error) {
			n := strings.NewReplacer("_", "-", ".", "-").Replace(name) // Azure takes letters, digits and -
			if !plainRe.MatchString(n) {
				return "", errors.New("Azure Key Vault takes letters, digits and - in a name, starting with a letter or digit; rename the key or keep it elsewhere")
			}
			return "azure-kv://" + rest + "/" + n, nil
		},
		list: func(x *tx) ([]Item, []string, error) {
			// The list holds names and dates, no values.
			out, err := x.run(&call{place: rest, args: []string{"keyvault", "secret", "list", "--vault-name", rest, "--query", "[].name", "--output", "json", "--only-show-errors"}}, nil)
			if err != nil {
				return nil, nil, err
			}
			var names []string
			if json.Unmarshal(out, &names) != nil {
				return nil, nil, errUnexpected
			}
			var items []Item
			var unread []string
			for _, n := range names {
				if it, ok := named(ByID("azure-kv"), n, "azure-kv://"+rest+"/"+n); ok {
					items = append(items, it)
				} else {
					unread = append(unread, label(n))
				}
			}
			return items, unread, nil
		},
	}, nil
}

var dopplerNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func dopplerPlace(rest string) (*keyPlace, error) {
	ps, err := parts(rest, nameRe, 2, 2)
	if err != nil {
		return nil, errors.New("it needs project/config")
	}
	return &keyPlace{
		child: func(name string) (string, error) {
			if !dopplerNameRe.MatchString(name) {
				return "", errors.New("Doppler takes capital letters, digits and _ in a name; rename the key or keep it elsewhere")
			}
			return "doppler://" + rest + "/" + name, nil
		},
		list: func(x *tx) ([]Item, []string, error) {
			out, err := x.run(&call{args: []string{"secrets", "--only-names", "--json", "--project", ps[0], "--config", ps[1]}}, nil)
			if err != nil {
				return nil, nil, err
			}
			// A list of names, or an object with a member for each.
			var names []string
			if json.Unmarshal(out, &names) != nil {
				var m map[string]json.RawMessage
				if json.Unmarshal(out, &m) != nil {
					return nil, nil, errUnexpected
				}
				for n := range m {
					names = append(names, n)
				}
				sort.Strings(names)
			}
			var items []Item
			var unread []string
			for _, n := range names {
				if n == "DOPPLER_PROJECT" || n == "DOPPLER_CONFIG" || n == "DOPPLER_ENVIRONMENT" { // Doppler's own
					continue
				}
				if it, ok := named(ByID("doppler"), n, "doppler://"+rest+"/"+n); ok {
					items = append(items, it)
				} else {
					unread = append(unread, label(n))
				}
			}
			return items, unread, nil
		},
	}, nil
}

func infisicalPlace(rest string) (*keyPlace, error) {
	ps, err := parts(rest, nameRe, 2, 31)
	if err != nil {
		return nil, errors.New("it needs the project's ID and the environment, then the folder if there is one")
	}
	return &keyPlace{
		child: func(name string) (string, error) { return "infisical://" + rest + "/" + name, nil },
		list: func(x *tx) ([]Item, []string, error) {
			args := []string{"secrets", "--projectId", ps[0], "--env", ps[1], "--path", "/" + strings.Join(ps[2:], "/"), "--output", "json", "--silent"}
			out, err := x.run(&call{args: append([]string{"secrets-manager"}, args...), old: args}, nil)
			if err != nil {
				return nil, nil, err
			}
			// It has no list of names alone. Only the names are read.
			var list []struct {
				Key string `json:"secretKey"`
			}
			if json.Unmarshal(out, &list) != nil {
				return nil, nil, errUnexpected
			}
			var items []Item
			var unread []string
			for _, s := range list {
				if it, ok := named(ByID("infisical"), s.Key, "infisical://"+rest+"/"+s.Key); ok {
					items = append(items, it)
				} else {
					unread = append(unread, label(s.Key))
				}
			}
			return items, unread, nil
		},
	}, nil
}
