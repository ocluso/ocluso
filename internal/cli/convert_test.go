package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestWhatLooksLikeAKey(t *testing.T) {
	kinds := map[keyKind]string{notKey: "no", plainKey: "key", emptyKey: "empty", keptKey: "kept"}
	for src, want := range map[string]string{
		"GITHUB_TOKEN=" + "ghp_" + "a1b2c3d4e5f6g7h8i9":            "key",
		"DB_PASSWORD='correct horse battery'":                      "kept",
		"AWS_ACCESS_KEY_ID=" + "AKIA" + "ABCDEFGHIJKLMNOP":         "key",
		"DATABASE_URL=postgres://app:s3cretpass@db.acme.io/x":      "key",
		"DATABASE_URL=postgres://postgres:postgres@localhost/x":    "no",
		"DATABASE_URL=postgres://app:s3cretpass@db/x":              "no", // a compose service
		"API_URL=https://api.example.com":                          "no",
		"SMTP_PASS=hunter2hunter":                                  "kept",
		"SMTP_PASS=hunter2hunter2Xq9w":                             "key",
		"X_KEY=key_AbCdEfGhqRsTuVwXyZKwQpLmZr":                     "key",
		"X_KEY=HomepageSectionsConfiguration":                      "kept",
		"POSTGRES_PASSWORD=postgres":                               "kept",
		"CACHE_KEY=homepage":                                       "kept",
		"CACHE_KEY=homepage-sections-v2":                           "kept",
		"SESSION_SECRET=6ba7b810-9dad-11d1-80b4-00c04fd430c8":      "kept",
		"TOKEN_ADDRESS=0xdAC17F958D2ee523a2206206994597C13D831ec7": "no",
		"MINT_KEY=0xdAC17F958D2ee523a2206206994597C13D831ec7":      "kept",
		"JWT_PUBLIC_KEY=abcdefgh12345":                             "no",
		"TLS_KEY=./certs/server.key":                               "no",
		"TOKEN_ENDPOINT_SECRET=https://login.acme.io/token":        "no",
		// The name says it is an address or a setting; only a key's own format counts then.
		"OAUTH2_TOKEN_ENDPOINT=/oauth2/v1/token":                      "no",
		"OAUTH2_TOKEN_ENDPOINT=login.acme.io/oauth2/v2.0/token":       "no",
		"OIDC_TOKEN_URI=/connect/token2":                              "no",
		"TOKEN_HOST=auth2.acme-internal.io":                           "no",
		"API_TOKEN_SCOPES=repo,read:org,gist2":                        "no",
		"OAUTH2_TOKEN_ENDPOINT=" + "ghp_" + strings.Repeat("aB3", 12): "key",
		"PORT=3000":             "no",
		"NODE_ENV=development":  "no",
		"MAX_TOKENS=4096":       "no",
		"TOKEN_EXPIRY=86400000": "no",
		"ENABLE_TOKEN=true":     "no",
		"NEXT_PUBLIC_API_KEY=" + "AIza" + strings.Repeat("a", 35): "no",
		"VITE_SECRET=abcdefgh123":                                 "no",
		"STRIPE_KEY=":                                             "empty",
		"STRIPE_KEY=\"\"":                                         "empty",
		"STRIPE_KEY=your-key-here":                                "empty",
		"STRIPE_KEY=sk_test_your_key_here":                        "empty",
		"STRIPE_KEY=<your-key>":                                   "empty",
		"STRIPE_KEY=sk-...":                                       "empty",
		"GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxx":                       "empty",
		"DB_PASSWORD=changeme":                                    "empty",
		"DB_PASSWORD=changeme-prod-2024":                          "kept", // may be real: never replaced unasked
		"DB_PASSWORD=abc":                                         "kept",
		"DB_PASSWORD=a$b-long-enough":                             "kept",
		"DB_PASSWORD=one-value-1\nDB_PASSWORD=two-value-2":        "kept",
		"GITHUB_TOKEN=ocluso://GITHUB_TOKEN":                      "no",
		"AWS_SECRET_ACCESS_KEY=abcdefgh12345678\nAWS_SESSION_TOKEN=abcdefgh12": "kept",
	} {
		f := &dotenv.File{Entries: dotenv.Parse(src)}
		if k, why := newClassifier(&store.File{}, f, nil).look(f.Entries[0]); kinds[k] != want {
			t.Errorf("%q: %s (%s), want %s", src, kinds[k], why, want)
		}
	}
	// A variable chosen with --only counts even if it doesn't look like one.
	f := &dotenv.File{Entries: dotenv.Parse("DB_PASSWORD=changeme-prod-2024\nINTERNAL=abcdef1")}
	for _, e := range f.Entries {
		if k, _ := newClassifier(&store.File{}, f, []string{"DB_PASSWORD", "INTERNAL"}).look(e); k != plainKey {
			t.Errorf("--only %s: %d", e.Var, k)
		}
	}
}

func TestExampleHoldsNoValues(t *testing.T) {
	secret := "s3cret" + "-value-123"
	src := &dotenv.File{Src: "", Entries: dotenv.Parse("# old: " + secret + "\nPORT=3000\nAPI_KEY=" + secret + "\nGH=ocluso://github-work\nNOTE=" + secret + "\nPEM=\"" + secret + "\nx\"\n")}
	text, _, err := exampleText(src, nil, nil)
	if err != nil || strings.Contains(text, secret) || strings.Contains(text, "3000") {
		t.Fatalf("%v\n%s", err, text)
	}
	for _, want := range []string{"\nPORT=\n", "\nAPI_KEY=ocluso://API_KEY\n", "\nGH=ocluso://github-work\n", "\nNOTE=\n", "\nPEM=\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q:\n%s", want, text)
		}
	}
	// An existing template keeps its own lines; keys lose their values.
	have := "# Ours\nPORT=8080 # default\nAPI_KEY=" + secret + "\nGH=ocluso://team-name\nOTHER_TOKEN=" + secret
	cur := &dotenv.File{Src: have, Entries: dotenv.Parse(have)}
	text, changed, err := exampleText(src, cur, nil)
	want := "# Ours\nPORT=8080 # default\nAPI_KEY=ocluso://API_KEY\nGH=ocluso://team-name\nOTHER_TOKEN=ocluso://OTHER_TOKEN\nNOTE=\nPEM=\n"
	if err != nil || text != want || len(changed) != 4 {
		t.Fatalf("%v %v\n%s", err, changed, text)
	}
	again, changed, err := exampleText(src, &dotenv.File{Src: text, Entries: dotenv.Parse(text)}, nil)
	if err != nil || again != text || len(changed) != 0 {
		t.Fatalf("a second run must change nothing: %v %v", err, changed)
	}
}

func TestGuessStart(t *testing.T) {
	bin := t.TempDir()
	for _, c := range []string{"npm", "pnpm", "uv", "docker"} {
		os.WriteFile(filepath.Join(bin, c), []byte("#!/bin/sh\n"), 0o755)
	}
	t.Setenv("PATH", bin)
	t.Setenv("HOME", t.TempDir())
	for _, c := range []struct {
		files map[string]string
		want  startGuess
	}{
		{map[string]string{"package.json": `{"scripts":{"dev":"x","start":"y"}}`, "package-lock.json": ""}, startGuess{"npm", "npm run dev"}},
		{map[string]string{"package.json": `{"scripts":{"start":"y"}}`, "pnpm-lock.yaml": ""}, startGuess{"pnpm", "pnpm run start"}},
		{map[string]string{"package.json": `{}`, "package-lock.json": "", "pnpm-lock.yaml": ""}, startGuess{}},    // two: which?
		{map[string]string{"package.json": `{"packageManager":"pnpm@9"}`, "package-lock.json": ""}, startGuess{}}, // says another
		{map[string]string{"package.json": `{}`, "yarn.lock": ""}, startGuess{}},                                  // not installed
		{map[string]string{"package.json": `{}`}, startGuess{}},                                                   // no lockfile
		{map[string]string{"pyproject.toml": "", "uv.lock": "", "manage.py": ""}, startGuess{"uv", "uv run python manage.py runserver"}},
		{map[string]string{"manage.py": ""}, startGuess{"", "python manage.py runserver"}},
		{map[string]string{"compose.yaml": "services:"}, startGuess{"docker", "docker compose up"}},
		{map[string]string{"compose.yaml": "services:", "package.json": `{"scripts":{"dev":"x"}}`, "package-lock.json": ""}, startGuess{"npm", "npm run dev"}},
		{map[string]string{"main.go": ""}, startGuess{}},
	} {
		dir := t.TempDir()
		for n, b := range c.files {
			os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644)
		}
		if g := guessStart(dir); g != c.want {
			t.Errorf("%v: %+v, want %+v", c.files, g, c.want)
		}
	}
	// A package of a monorepo: the lockfile is at the root of the repository, not beyond.
	root := t.TempDir()
	api := filepath.Join(root, "repo", "packages", "api")
	os.MkdirAll(api, 0o755)
	os.WriteFile(filepath.Join(api, "package.json"), []byte(`{"scripts":{"dev":"x"}}`), 0o644)
	os.WriteFile(filepath.Join(root, "package-lock.json"), nil, 0o644)
	os.Mkdir(filepath.Join(root, "repo", ".git"), 0o755)
	if g := guessStart(api); g != (startGuess{}) {
		t.Errorf("a lockfile outside the repository counted: %+v", g)
	}
	os.WriteFile(filepath.Join(root, "repo", "pnpm-lock.yaml"), nil, 0o644)
	if g := guessStart(api); g.start != "pnpm run dev" {
		t.Errorf("monorepo: %+v", g)
	}
}

// A ".git" file can come with a download and point anywhere. It must not lead
// to another folder's approved .env.
func TestEnvRootStaysInTheTree(t *testing.T) {
	root := physical(t.TempDir())
	t.Setenv("HOME", filepath.Join(root, "home"))
	mine, evil := filepath.Join(root, "mine"), filepath.Join(root, "evil")
	os.MkdirAll(filepath.Join(mine, ".git", "worktrees", "x"), 0o755)
	os.MkdirAll(filepath.Join(evil, "sub"), 0o755)
	os.WriteFile(filepath.Join(mine, ".env"), []byte("A=ocluso://A\n"), 0o600)
	os.WriteFile(filepath.Join(evil, ".git"), []byte("gitdir: "+mine+"/.git/worktrees/x\n"), 0o644)
	if repoRoot(evil) != mine {
		t.Fatal("test setup: expected repoRoot to follow the file")
	}
	if d := envDir(filepath.Join(evil, "sub")); d != evil {
		t.Fatalf("envDir = %s", d)
	}
	if f := envFilesAt(envDir(evil)); len(f) != 0 {
		t.Fatalf("found %v", f)
	}
}

func TestInstalls(t *testing.T) {
	for line, want := range map[string]bool{
		"npm install": true, "npm i": true, "npm ci": true, "npm": true, "npm exec x": true, "npm --prefix x install": true, "npm publish": true,
		"npm run dev": false, "npm -w api run dev": false, "npm test": false, "npm start": false, "npm --silent run x": false,
		"pnpm install": true, "pnpm": true, "pnpm --filter api add x": true, "pnpm dlx x": true, "pnpm -r rebuild": true, "pnpm --unknown v install": true,
		"pnpm dev": false, "pnpm -r dev": false, "pnpm --filter api dev": false, "pnpm run install-things": false,
		"yarn": true, "yarn --frozen-lockfile": true, "yarn --cwd web": true, "yarn add x": true, "yarn workspace api add x": true, "yarn dlx x": true,
		"yarn dev": false, "yarn workspace api dev": false, "yarn workspaces foreach run build": false, "yarn dev add": false,
		"bun install": true, "bun x y": true, "bun index.ts": false, "bun run dev": false,
		"uv sync": true, "uv add x": true, "uv pip install x": true, "uv run app.py": false, "poetry install": true, "poetry run x": false,
		"docker build .": true, "docker compose build": true, "docker compose up": false, "docker compose -f x.yml up -d": false, "docker pull x": true,
		"npx x": true, "uvx x": true, "node app.js": false, "make install": false,
	} {
		f := strings.Fields(line)
		if got := installs(f[0], f[1:]); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
}

func TestOtherReadersOfEnv(t *testing.T) {
	for name, text := range map[string]string{
		"Makefile": "-include .env\nexport\n", ".envrc": "dotenv\n", "Procfile": "web: node x\n", "scripts/dev.sh": "set -a; . ./.env; set +a\n", "run": "#!/bin/bash\nsource .env\n",
		"justfile": "set dotenv-load\n", "compose.yml": "services:\n  a:\n    env_file: .env\n", ".vscode/launch.json": `{"envFile":"${workspaceFolder}/.env"}`,
		"package.json": `{"scripts":{"dev":"export $(cat .env | xargs) && node ."}}`, "src/a.js": "require('dotenv').config({ override: true })", "b.py": "from dotenv import dotenv_values\ncfg = dotenv_values('.env')\n",
	} {
		dir := t.TempDir()
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644)
		if all, _ := envReaders(dir, []string{"A"}, true); len(all) != 1 || !strings.Contains(all[0], name) {
			t.Errorf("%s: %v", name, all)
		}
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"Makefile": "dev:\n\tnpm run dev # needs .env\n", "a.js": "require('dotenv').config()", "compose.yaml": "services:\n  db:\n    environment:\n      P: ${DB_PASSWORD:-x}\n", "b.sh": "cp .env.example .env\n"} {
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644)
	}
	all, by := envReaders(dir, []string{"DB_PASSWORD", "OTHER"}, false)
	if len(all) != 0 || len(by) != 1 || by["DB_PASSWORD"] == "" {
		t.Errorf("%v %v", all, by)
	}
	if _, by = envReaders(dir, []string{"DB_PASSWORD"}, true); len(by) != 0 {
		t.Errorf("with the docker shim: %v", by)
	}
}
