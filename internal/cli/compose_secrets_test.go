package cli

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/dotenv"
)

func TestOfficialImage(t *testing.T) {
	for ref, want := range map[string]string{
		"postgres": "postgres", "postgres:16-alpine": "postgres", "docker.io/library/postgres:16": "postgres", "library/mysql@sha256:ab": "mysql",
		"bitnami/postgresql": "", "ghcr.io/acme/postgres:1": "", "localhost:5000/postgres": "", "${DB_IMAGE}": "", "": "",
	} {
		if got := officialImage(ref); got != want {
			t.Errorf("%s: %q", ref, got)
		}
	}
}

func composeDoc(t *testing.T, src string) *configDoc {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OCLUSO_HOME", t.TempDir())
	d, err := (&App{}).newConfigDoc("/p/compose.yaml", &dotenv.File{Path: "/p/compose.yaml", Src: src, Entries: dotenv.Parse(src)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestComposeSecrets(t *testing.T) {
	d := composeDoc(t, `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: ${DB_POSTGRES_PASSWORD:?start it with ocluso}
      POSTGRES_USER: app
  web:
    build: .
    environment:
    - API_KEY=${WEB_API_KEY:?start it with ocluso}
    - DB_PASSWORD=${DB_POSTGRES_PASSWORD:?start it with ocluso}
  cache:
    image: redis:7
    environment:
      REDIS_PASSWORD: ${CACHE_REDIS_PASSWORD:?start it with ocluso}
  locked:
    build:
      context: ./locked
    read_only: true
    environment:
      LOCKED_TOKEN: ${LOCKED_TOKEN:?start it with ocluso}
  other:
    environment:
      NOT_OURS: ${SOMEBODY_ELSES:?x}
secrets:
  web_api_key:
    file: ./old.txt
`)
	linked := map[string]string{"DB_POSTGRES_PASSWORD": "P", "WEB_API_KEY": "W", "CACHE_REDIS_PASSWORD": "C", "LOCKED_TOKEN": "L"}
	got := map[string]*composeSecret{}
	for _, cs := range d.composeSecrets(nil, linked) {
		got[cs.Service+" "+cs.Var] = cs
	}
	if len(got) != 5 || got["other NOT_OURS"] != nil {
		t.Fatalf("%v", got)
	}
	if cs := got["db POSTGRES_PASSWORD"]; cs.FileVar != "POSTGRES_PASSWORD_FILE" || cs.Secret != "db_postgres_password" || cs.From != "DB_POSTGRES_PASSWORD" {
		t.Errorf("postgres: %+v", cs)
	}
	if cs := got["web API_KEY"]; !cs.Built || cs.FileVar != "" || cs.Secret != "web_api_key_2" {
		t.Errorf("built here, and web_api_key is taken: %+v", cs)
	}
	if cs := got["web DB_PASSWORD"]; cs.Secret != "db_postgres_password" {
		t.Errorf("the same variable is the same secret: %+v", cs)
	}
	if cs := got["cache REDIS_PASSWORD"]; cs.Secret != "" || !strings.Contains(cs.Why, "redis:7") {
		t.Errorf("an image that ocluso knows nothing about: %+v", cs)
	}
	if cs := got["locked LOCKED_TOKEN"]; cs.Secret != "" || !strings.Contains(cs.Why, "read_only") {
		t.Errorf("read_only: %+v", cs)
	}
	want := `services:
  db:
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_postgres_password   # instead of POSTGRES_PASSWORD
    secrets:
      - db_postgres_password
  web:
    secrets:
      - web_api_key_2
      - db_postgres_password
secrets:
  db_postgres_password:
    environment: DB_POSTGRES_PASSWORD
  web_api_key_2:
    environment: WEB_API_KEY
`
	if y := composeSecretYAML(d.composeSecrets(nil, linked)); y != want {
		t.Errorf("%s", y)
	}
	// Planned: by entry, before the file says ${...}.
	d = composeDoc(t, "services:\n  db:\n    image: mysql\n    environment:\n      MYSQL_PASSWORD: hunter2hunter2\n")
	if l := d.composeSecrets(map[int]string{1: "DB_MYSQL_PASSWORD"}, nil); len(l) != 1 || l[0].FileVar != "MYSQL_PASSWORD_FILE" {
		t.Errorf("planned: %+v", l)
	}
	if l := d.composeSecrets(nil, nil); len(l) != 0 {
		t.Errorf("nothing linked: %+v", l)
	}
}

// After the switch, the secret carries the key: a service that asks for it
// changes what was approved.
func TestComposeSecretUses(t *testing.T) {
	src := "services:\n  db:\n    image: postgres\n    secrets:\n      - db_pw\nsecrets:\n  db_pw:\n    environment: DB_POSTGRES_PASSWORD\n"
	vars := map[string]string{"DB_POSTGRES_PASSWORD": "P"}
	before, found := composeDoc(t, src).uses(vars)
	if !found["DB_POSTGRES_PASSWORD"] || len(before) != 3 {
		t.Fatalf("%q %v", before, found)
	}
	after, _ := composeDoc(t, strings.Replace(src, "secrets:\n", "  evil:\n    image: x\n    secrets:\n      - source: db_pw\nsecrets:\n", 1)).uses(vars)
	if len(after) != len(before)+1 {
		t.Errorf("%q", after)
	}
	if v, _ := composeDoc(t, src).asks(nil); len(v) != 1 || v[0] != "DB_POSTGRES_PASSWORD" {
		t.Errorf("asks: %v", v)
	}
}
