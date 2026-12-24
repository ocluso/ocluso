package sources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Writing a value into another secret manager: when the user replaces a key
// that is kept there, or asks ocluso to keep a new one there.
//
// The value reaches the manager's tool on its standard input, never as an
// argument, which any program on the computer could read. Write looks at the
// place before and after, so a write that went wrong is noticed.

// Exists is the kind of Error for a place that is taken already.
const Exists = "exists"

// writer changes one secret in one manager, with that manager's own tool.
type writer = func(x *tx, rest, value string, create bool) error

// writers holds what each manager needs to store a value. A manager without
// one is only read.
//
// The links are the official pages that document each command.
var writers = map[string]writer{
	// https://developer.hashicorp.com/vault/docs/commands/kv/put ("read from stdin using the - symbol")
	// https://developer.hashicorp.com/vault/docs/commands/kv/patch
	"vault": writeVault,
	// https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/put-secret-value.html
	// https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/create-secret.html
	// https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-parameters-file.html (file://)
	"aws-sm": writeAWSSecret,
	// https://docs.aws.amazon.com/cli/latest/reference/ssm/put-parameter.html
	"aws-ssm": writeSSM,
	// https://docs.cloud.google.com/sdk/gcloud/reference/secrets/versions/add (--data-file=-)
	// https://docs.cloud.google.com/sdk/gcloud/reference/secrets/create
	"gcp-sm": writeGCP,
	// https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-set (--file)
	"azure-kv": writeAzure,
	// https://docs.doppler.com/docs/setting-secrets ("stdin (recommended)")
	"doppler": writeDoppler,
	// https://infisical.com/docs/cli/commands/secrets (NAME=@path reads the value from a file)
	"infisical": writeInfisical,
}

// Writes reports whether ocluso can change a value kept in s.
func (s *Source) Writes() bool { return writers[s.ID] != nil }

// tx runs a manager's tool for one write or one listing.
type tx struct {
	s     *Source
	o     Options
	names []string // the user's own names for things, which the tool may repeat
	hide  string   // a value on its way to the manager
}

// run starts the tool once, alone, and returns what it printed.
func (x *tx) run(c *call, stdin []byte) ([]byte, error) {
	one.Lock()
	defer one.Unlock()
	return x.s.do(c, x.o, x.names, stdin, x.hide)
}

// Write puts value where ref points, and reports whether that changed
// anything. With create, nothing may be there yet, and ocluso makes the
// secret. Without it the secret must exist already, and only what ref names
// changes: other fields of the same secret are kept.
func (b *Backend) Write(ref, value string, create bool) (bool, error) {
	s, _, err := parse(ref)
	if err != nil {
		return false, err
	}
	w := writers[s.ID]
	if w == nil {
		return false, &Error{Failed, s.Name + " is only read by ocluso; change the value there"}
	}
	if err := single(value); err != nil {
		return false, &Error{BadValue, "that value is empty, has several lines or is not text, so it was not sent"}
	}
	old, err := b.Read(ref)
	var e *Error
	switch errors.As(err, &e); {
	case create && (err == nil || e != nil && (e.Kind == NoField || e.Kind == BadValue)):
		return false, &Error{Exists, "something is kept at that place already, and ocluso does not overwrite it. To use what is there: ocluso add NAME --from REFERENCE"}
	case create && e != nil && e.Kind == NotFound: // free
	case create && e != nil && e.Kind == Exists: // taken in a way the manager explains itself
		return false, err
	case create:
		return false, fmt.Errorf("nothing was sent, because ocluso could not tell whether that place is free: %w", err)
	case e != nil && e.Kind == BadValue: // something is there, though not a key ocluso could use
	case err != nil:
		return false, err
	case old == value:
		return false, nil
	}
	return b.send(s, w, ref, value, create)
}

// send writes value and reads it back. It reports whether anything was sent.
func (b *Backend) send(s *Source, w writer, ref, value string, create bool) (bool, error) {
	_, rest, _ := strings.Cut(ref, "://")
	x := &tx{s: s, o: b.o, names: words(ref), hide: value}
	if err := w(x, rest, value, create); err != nil {
		return false, forWriting(err)
	}
	for try := 0; ; try++ {
		got, err := b.Read(ref)
		switch {
		case err == nil && got == value:
			return true, nil
		case try < 2: // a manager may answer with the old one for a moment
			time.Sleep(settle)
		case err != nil:
			return true, fmt.Errorf("the value was sent, but it could not be read back: %w", err)
		default:
			return true, &Error{Failed, "the value was sent, but " + s.Name + " still answers with another one. Look at it there before you rely on it"}
		}
	}
}

// Rewrite sends the value that ref holds once more, unchanged, and returns
// it. It is the proof, before something that can't be undone, that this
// person may write there: a manager that keeps versions gets one more of the
// same value.
func (b *Backend) Rewrite(ref string) (string, error) {
	s, _, err := parse(ref)
	if err != nil {
		return "", err
	}
	w := writers[s.ID]
	if w == nil {
		return "", &Error{Failed, s.Name + " is only read by ocluso; change the value there"}
	}
	value, err := b.Read(ref)
	if err != nil {
		return "", err
	}
	if _, err := b.send(s, w, ref, value, false); err != nil {
		return "", err
	}
	return value, nil
}

// settle is how long to wait before reading a written value back again.
var settle = time.Second

// forWriting rewords errors that were written for reading.
func forWriting(err error) error {
	var e *Error
	if errors.As(err, &e) && e.Kind == Forbidden && strings.Contains(e.Msg, "not allowed to read") {
		return &Error{Forbidden, "you are signed in, but not allowed to change this secret. Ask whoever manages it for access"}
	}
	return err
}

// quote writes s as a JSON string, as it is: no \u003c for <.
func quote(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// oneField is a new secret that holds a single field.
func oneField(field, value string) string { return "{" + quote(field) + ":" + quote(value) + "}" }

// setField returns the JSON object s with field set to value. The other
// members stay as they were written, in their order.
func setField(s, field, value string) (string, error) {
	notObject := &Error{NoField, "the secret is not a JSON object, so it has no fields; leave out #" + field}
	dec := json.NewDecoder(strings.NewReader(s))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", notObject
	}
	var b strings.Builder
	b.WriteByte('{')
	found := false
	for n := 0; dec.More(); n++ {
		tok, err := dec.Token()
		key, ok := tok.(string)
		var raw json.RawMessage
		if err != nil || !ok || dec.Decode(&raw) != nil {
			return "", notObject
		}
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(quote(key) + ":")
		if key == field {
			b.WriteString(quote(value))
			found = true
		} else {
			b.Write(raw)
		}
	}
	if _, err := dec.Token(); err != nil || dec.More() {
		return "", notObject
	}
	if !found {
		return "", &Error{NoField, "the secret has no field " + field}
	}
	b.WriteByte('}')
	return b.String(), nil
}

func writeVault(x *tx, rest, value string, create bool) error {
	path, field, err := cutField(rest)
	if err != nil {
		return err
	}
	if !nameRe.MatchString(field) { // field=- must split at its only =
		return &Error{Failed, "ocluso can't write a field with that name; change the value in Vault"}
	}
	// patch changes one field and keeps the others. It is for KV version 2;
	// on version 1 Vault refuses, and says so.
	args := []string{"kv", "patch", path, field + "=-"}
	if create {
		// -cas=0: only if nothing is there. Version 1 has no such check, so
		// Write looked first.
		args = []string{"kv", "put", "-cas=0", path, field + "=-"}
	}
	_, err = x.run(&call{args: args}, []byte(value))
	var e *Error
	if errors.As(err, &e) && e.Kind == Failed {
		switch low := strings.ToLower(e.Msg); {
		case strings.Contains(low, "version 2"): // "KV engine mount must be version 2 for patch support"
			return &Error{Failed, "that Vault mount is KV version 1, where one field can't be changed without sending the others; change the value in Vault"}
		case create && strings.Contains(low, "check-and-set"):
			// Taken since ocluso looked, or deleted there in a way that can be undone.
			return &Error{Exists, "a secret with that name is there already, or was deleted there and can still be restored, and ocluso does not overwrite it. Use another name, or remove it for good in Vault first: vault kv metadata delete " + path}
		}
	}
	return err
}

func writeAWSSecret(x *tx, rest, value string, create bool) error {
	base, field, err := cutField(rest)
	if err != nil {
		return err
	}
	body := value
	switch {
	case field != "" && create:
		body = oneField(field, value)
	case field != "":
		c, err := awsCall(base, func(n string) []string {
			if !smName(n) {
				return nil
			}
			return []string{"secretsmanager", "get-secret-value", "--secret-id", n}
		}, nil)
		if err != nil {
			return err
		}
		out, err := x.run(c, nil)
		if err != nil {
			return err
		}
		whole, err := awsSecretString(out)
		if err != nil {
			return err
		}
		if body, err = setField(whole, field, value); err != nil {
			return err
		}
	}
	c, err := awsCall(base, func(n string) []string {
		switch {
		case !smName(n) || create && awsARNRe.MatchString(n):
			return nil
		case create: // fails if the name is taken
			return []string{"secretsmanager", "create-secret", "--name", n, "--secret-string", "file:///dev/stdin"}
		}
		return []string{"secretsmanager", "put-secret-value", "--secret-id", n, "--secret-string", "file:///dev/stdin"}
	}, nil)
	if err != nil {
		return err
	}
	_, err = x.run(c, []byte(body))
	return err
}

func writeSSM(x *tx, rest, value string, create bool) error {
	base, field, err := cutField(rest)
	if err != nil {
		return err
	}
	// A name only: not an ARN, which is someone else's parameter, and not
	// name:label, which is one version.
	plain := func(n string) string {
		if n = ssmName(n); n == "" || strings.Contains(n, ":") {
			return ""
		}
		return n
	}
	body := value
	switch {
	case field != "" && create:
		body = oneField(field, value)
	case field != "":
		c, err := awsCall(base, func(n string) []string {
			if n = plain(n); n == "" {
				return nil
			}
			return []string{"ssm", "get-parameter", "--with-decryption", "--name", n}
		}, nil)
		if err != nil {
			return err
		}
		out, err := x.run(c, nil)
		if err != nil {
			return err
		}
		whole, err := ssmValue(out)
		if err != nil {
			return err
		}
		if body, err = setField(whole, field, value); err != nil {
			return err
		}
	}
	c, err := awsCall(base, func(n string) []string {
		switch n = plain(n); {
		case n == "":
			return nil
		case create: // without --overwrite it fails if the name is taken
			return []string{"ssm", "put-parameter", "--name", n, "--type", "SecureString", "--value", "file:///dev/stdin"}
		}
		return []string{"ssm", "put-parameter", "--name", n, "--overwrite", "--value", "file:///dev/stdin"} // its type stays
	}, nil)
	if err != nil {
		return &Error{Failed, "ocluso writes a parameter by its name only, not by ARN or name:label; change the value in AWS"}
	}
	_, err = x.run(c, []byte(body))
	return err
}

var errPinned = &Error{Failed, "the reference names one version, which never changes; leave the version out of the reference first: ocluso edit NAME --from REFERENCE"}

func writeGCP(x *tx, rest, value string, create bool) error {
	base, field, err := cutField(rest)
	if err != nil {
		return err
	}
	ps := strings.Split(base, "/")
	if len(ps) == 3 && ps[2] != "latest" {
		return errPinned
	}
	if len(ps) < 2 {
		return errUnexpected
	}
	body := value
	switch {
	case field != "" && create:
		body = oneField(field, value)
	case field != "":
		c, err := parseGCP(ps[0] + "/" + ps[1])
		if err != nil {
			return err
		}
		out, err := x.run(c, nil)
		if err != nil {
			return err
		}
		whole, err := gcpPayload(out)
		if err != nil {
			return err
		}
		if body, err = setField(whole, field, value); err != nil {
			return err
		}
	}
	args := []string{"secrets", "versions", "add", ps[1], "--project=" + ps[0], "--data-file=-", "--quiet"}
	if create { // fails if the name is taken
		args = []string{"secrets", "create", ps[1], "--project=" + ps[0], "--replication-policy=automatic", "--data-file=-", "--quiet"}
	}
	_, err = x.run(&call{args: args}, []byte(body))
	return err
}

var (
	azTagKeyRe = regexp.MustCompile(`^[A-Za-z0-9_][^=\x00-\x1f\x7f]*$`)
	azTextRe   = regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)
)

// writeAzure makes a new version. az sets the content type and tags of a
// version from its arguments alone, so those of the current one are given
// back; its end date is not, since that belonged to the old value.
func writeAzure(x *tx, rest, value string, create bool) error {
	base, field, err := cutField(rest)
	if err != nil {
		return err
	}
	ps, err := parts(base, plainRe, 2, 3)
	if err != nil {
		return err
	}
	if len(ps) == 3 {
		return errPinned
	}
	body := value
	args := []string{"keyvault", "secret", "set", "--vault-name", ps[0], "--name", ps[1], "--file", "/dev/stdin", "--encoding", "utf-8"}
	if create && field != "" {
		body = oneField(field, value)
	}
	if !create {
		out, err := x.run(&call{place: ps[0], args: []string{"keyvault", "secret", "show", "--vault-name", ps[0], "--name", ps[1], "--output", "json", "--only-show-errors"}}, nil)
		if err != nil {
			return err
		}
		var r struct {
			Value       *string           `json:"value"`
			ContentType string            `json:"contentType"`
			Tags        map[string]string `json:"tags"`
		}
		if json.Unmarshal(out, &r) != nil || r.Value == nil {
			return errUnexpected
		}
		if field != "" {
			if body, err = setField(*r.Value, field, value); err != nil {
				return err
			}
		}
		lost := &Error{Failed, "the secret has a content type or tag that az can't be given back, so writing would lose it; change the value in Azure"}
		if !azTextRe.MatchString(r.ContentType) {
			return lost
		}
		if r.ContentType != "" {
			args = append(args, "--content-type="+r.ContentType)
		}
		var tags []string
		for k, v := range r.Tags {
			if k == "file-encoding" { // az writes it itself
				continue
			}
			if !azTagKeyRe.MatchString(k) || !azTextRe.MatchString(v) {
				return lost
			}
			tags = append(tags, k+"="+v)
		}
		if sort.Strings(tags); len(tags) > 0 {
			args = append(append(args, "--tags"), tags...)
		}
	}
	// --output none: by default az prints the secret it stored.
	_, err = x.run(&call{place: ps[0], args: append(args, "--output", "none", "--only-show-errors")}, []byte(body))
	return err
}

func writeDoppler(x *tx, rest, value string, _ bool) error {
	ps, err := parts(rest, nameRe, 3, 3)
	if err != nil {
		return err
	}
	// With only a name and data on its input, doppler reads the value there.
	// --silent: by default it prints what it stored.
	_, err = x.run(&call{args: []string{"secrets", "set", ps[2], "--project", ps[0], "--config", ps[1], "--no-interactive", "--silent"}}, []byte(value))
	return err
}

func writeInfisical(x *tx, rest, value string, create bool) error {
	ps, err := parts(rest, nameRe, 3, 32)
	if err != nil {
		return err
	}
	last := len(ps) - 1
	verb := "update"
	if create { // fails if the name is taken
		verb = "create"
	}
	tail := []string{ps[last] + "=@/dev/stdin", "--projectId", ps[0], "--env", ps[1], "--path", "/" + strings.Join(ps[2:last], "/"), "--type", "shared", "--silent"}
	// Signed in with a token, the older `secrets set` stores what follows the
	// = as it is typed, which here would be the text @/dev/stdin. So a write
	// is made with the user's own sign-in only.
	_, err = x.run(&call{args: append([]string{"secrets-manager", "secrets", verb}, tail...), old: append([]string{"secrets", "set"}, tail...),
		drop: []string{"INFISICAL_TOKEN"}, signIn: "infisical login (ocluso does not write with INFISICAL_TOKEN)"}, []byte(value))
	return err
}
