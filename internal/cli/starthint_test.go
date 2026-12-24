package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestParseTyped(t *testing.T) {
	home, _ := os.UserHomeDir()
	for _, c := range []struct{ line, prog, args, dir, say string }{
		{"node server.js", "node", "server.js", "/w", "ocluso run -- node server.js"},
		{"  node  server.js  ", "node", "server.js", "/w", "ocluso run -- node  server.js"},
		{"node --inspect src/handlers/checkout_session_v2.test.js", "node", "--inspect src/handlers/checkout_session_v2.test.js", "/w", "ocluso run -- node --inspect src/handlers/checkout_session_v2.test.js"},
		{"PORT=3000 DEBUG=1 node server.js", "node", "server.js", "/w", "PORT=3000 DEBUG=1 ocluso run -- node server.js"},
		{"time nohup python3 app.py --port 80 > out.log 2>&1 &", "python3", "app.py --port 80", "/w", "time nohup ocluso run -- python3 app.py --port 80 > out.log 2>&1 &"},
		{"npm run dev | tee log", "npm", "run dev", "/w", "ocluso run -- npm run dev | tee log"},
		{"npm test && npm run deploy", "npm", "test", "/w", "ocluso run -- npm test"},
		{"make dev; echo done", "make", "dev", "/w", "ocluso run -- make dev"},
		{"cd api && npm start", "npm", "start", "/w/api", "cd api && ocluso run -- npm start"},
		{"cd ~/shop && ./bin/dev", "./bin/dev", "", filepath.Join(home, "shop"), "cd ~/shop && ocluso run -- ./bin/dev"},
		{`node -e 'console.log("a b")' "x y"`, "node", `-e|console.log("a b")|x y`, "/w", `ocluso run -- node -e 'console.log("a b")' "x y"`},
		{"timeout 30 node server.js", "node", "server.js", "/w", "timeout 30 ocluso run -- node server.js"},
		{"env NODE_ENV=test node t.js", "node", "t.js", "/w", "env NODE_ENV=test ocluso run -- node t.js"},
		// docker reads the file itself: it gets the filled-in one through a pipe
		{"docker run --rm --env-file .env -p 8080:80 shop:latest", "docker", "run --rm --env-file .env -p 8080:80 shop:latest", "/w", "ocluso run --file .env -- docker run --rm --env-file {} -p 8080:80 shop:latest"},
		{"docker run --env-file=conf/.env shop", "docker", "run --env-file=conf/.env shop", "/w", "ocluso run --file conf/.env -- docker run --env-file={} shop"},
		{"docker run --env-file .env --env-file .env.local shop | cat", "docker", "run --env-file .env --env-file .env.local shop", "/w", "ocluso run --file .env -- docker run --env-file {} …"},
		{"docker compose up", "docker", "compose up", "/w", "ocluso run -- docker compose up"},
	} {
		got := parseTyped(c.line, "/w")
		if got == nil {
			t.Errorf("%q: not understood", c.line)
			continue
		}
		args := strings.Join(got.args, " ")
		if strings.Contains(c.args, "|") {
			args = strings.Join(got.args, "|")
		}
		if got.prog != c.prog || args != c.args || got.dir != c.dir || got.suggestion() != c.say {
			t.Errorf("%q: got %q %q in %q, suggestion %q", c.line, got.prog, got.args, got.dir, got.suggestion())
		}
	}
	// Too much to follow: nothing is said rather than something wrong.
	for _, line := range []string{"", "   ", "sudo node server.js", "for f in *.js; do node $f; done", "$RUNNER server.js", "`which node` x", "node 'open", `node "open`,
		"(cd api && npm start)", "env -i node x.js", "X=$(date) node x.js", "cd - && node x.js", "timeout node x.js", "if true; then node x; fi"} {
		if got := parseTyped(line, "/w"); got != nil && setup.Starter(filepath.Base(got.prog)) {
			t.Errorf("%q: understood as %q", line, got.prog)
		}
	}
}

// What was typed is not repeated when it may hold a key.
func TestSuggestionHidesKeys(t *testing.T) {
	made := "sk_" + "live_" + strings.Repeat("Qz7", 9) // made here: a literal would look like a key to GitHub
	for _, line := range []string{
		"STRIPE_SECRET_KEY=" + made + " node server.js",
		"API_TOKEN=abc node server.js",
		"node server.js --key " + made,
		"node server.js " + made,
		"node server.js --api-token=abc",
		"node server.js " + strings.Repeat("0a1b2c3d", 4),
		"node migrate.js postgres://admin:" + strings.Repeat("hunter", 2) + "@db.example.com/shop",
		"node server.js " + strings.Repeat("x", 400),
		"node server.js \x1b[2J",
	} {
		got := parseTyped(line, "/w")
		if got == nil {
			t.Fatalf("%q: not understood", line)
		}
		if s := got.suggestion(); s != "ocluso run -- node …" {
			t.Errorf("repeated what was typed: %q", s)
		}
	}
}

func TestStartsProgram(t *testing.T) {
	for line, want := range map[string]bool{
		"node server.js": true, "node": false, "node --version": false, "node -e 1": true,
		"python3 app.py": true, "python3": false, "python3 -m pip install x": false, "python3 -m venv .venv": false, "python3 -m flask run": true, "python3.12 manage.py runserver": true,
		"npm run dev": true, "npm start": true, "npm test": true, "npm install": false, "npm ci": false, "npm": false,
		"pnpm dev": true, "pnpm add left-pad": false, "yarn dev": true, "yarn add left-pad": false, "bun server.ts": true, "bun install": false,
		"npx next dev": true, "npx": false, "uv run app.py": true, "uv sync": false, "poetry run flask run": true, "poetry install": false,
		"go run .": true, "go test ./...": true, "go build ./...": false, "go mod tidy": false, "go version": false,
		"cargo run": true, "cargo build": false, "cargo test": true,
		"make": true, "make dev": true, "make build": false, "make clean": false, "make install": false,
		"docker compose up": true, "docker compose up -d": true, "docker run -e X img": true, "docker build .": false, "docker ps": false, "docker": false,
		"docker-compose up": true, "docker-compose build": false, "docker-compose ps": false,
		"bundle exec rails s": true, "bundle install": false, "rails s": true, "rails new shop": false,
		"./bin/dev": true, "./manage.py migrate": true, "./gradlew build": false, ".venv/bin/python": false, ".venv/bin/python app.py": true,
		"flask run": true, "uvicorn app:app": true, "pytest": true, "next": true, "next build": false, "vercel dev": true, "vercel": false, "heroku local": true, "heroku logs": false,
	} {
		w := strings.Fields(line)
		if got := startsProgram(w[0], w[1:]); got != want {
			t.Errorf("%q: starts a program = %v, want %v", line, got, want)
		}
	}
}

// The shell file and ocluso must agree on what a reference starts with.
func TestRefSchemes(t *testing.T) {
	for _, s := range sources.All {
		if !s.Fresh && !contains(setup.RefSchemes, s.ID) {
			t.Errorf("a .env may name %s://, which the shell file doesn't look for: add it to setup.RefSchemes", s.ID)
		}
	}
	if setup.RefSchemes[0] != "ocluso" {
		t.Error("ocluso:// is missing")
	}
}

// hintBox is a home folder with a converted project in it.
type hintBox struct {
	a    *App
	shop string
	env  string
}

func newHintBox(t *testing.T, approve bool) hintBox {
	t.Helper()
	a, _, _ := testApp(t)
	t.Setenv("OCLUSO_KEYRING", "none")
	b := hintBox{a: a, shop: filepath.Join(physical(config.Home()), "shop")}
	b.env = filepath.Join(b.shop, ".env")
	os.MkdirAll(filepath.Join(b.shop, "bin"), 0o755)
	os.MkdirAll(filepath.Join(b.shop, "api"), 0o755)
	os.Mkdir(filepath.Join(b.shop, ".git"), 0o755)
	os.WriteFile(filepath.Join(b.shop, "bin", "dev"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(b.shop, "notes.txt"), []byte("x\n"), 0o644)
	os.WriteFile(filepath.Join(b.shop, "..", "outside.sh"), []byte("#!/bin/sh\n"), 0o755)
	if err := os.WriteFile(b.env, []byte("PORT=3000\nSTRIPE_KEY=ocluso://SHOP_STRIPE_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.update(func(f *store.File) error {
		f.Tokens = append(f.Tokens, &store.Token{Name: "SHOP_STRIPE_KEY", Env: []string{"SHOP_STRIPE_KEY"}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if approve {
		b.approve(t)
	}
	return b
}

func (b hintBox) approve(t *testing.T) {
	t.Helper()
	refs := map[string]string{"STRIPE_KEY": "SHOP_STRIPE_KEY"}
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		tr.AllowEnv(&project.EnvFile{Path: b.env, Refs: refs}, refs, b.a.Now())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// link makes cmd a linked command, with its shim.
func (b hintBox) link(t *testing.T, cmd string) {
	t.Helper()
	var all []string
	if err := b.a.update(func(f *store.File) error {
		f.Settings.ExtraShims = append(f.Settings.ExtraShims, cmd)
		all = f.Commands()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := shims.Sync(config.ShimDir(), "/usr/local/bin/ocluso", all); err != nil {
		t.Fatal(err)
	}
}

func TestStartAdvice(t *testing.T) {
	b := newHintBox(t, true)
	const why = ".env has references (ocluso://…) that only ocluso fills in. Type instead:\n  "
	for _, c := range []struct {
		dir, line string
		code      int
		text      string
	}{
		{b.shop, "node server.js", hintSaid, "ocluso: started this way, node gets no keys: " + why + "ocluso run -- node server.js      To have plain `node` get them: ocluso shims add node"},
		{b.shop, "PORT=1 python3 app.py | tee log", hintSaid, "ocluso: started this way, python3 gets no keys: " + why + "PORT=1 ocluso run -- python3 app.py | tee log"},
		{b.shop, "./bin/dev", hintSaid, "ocluso: started this way, ./bin/dev gets no keys: " + why + "ocluso run -- ./bin/dev"},
		{b.shop, "make dev", hintSaid, "ocluso: started this way, make gets no keys: " + why + "ocluso run -- make dev"},
		{b.shop, "npx next dev", hintSaid, "ocluso: started this way, npx gets no keys: " + why + "ocluso run -- npx next dev"},
		// In a folder of the repository without a .env of its own, the one at the top counts.
		{filepath.Join(b.shop, "api"), "npm run dev", hintSaid, "ocluso: started this way, npm gets no keys: ~/shop/.env has references (ocluso://…) that only ocluso fills in. Type instead:\n  ocluso run -- npm run dev      To have plain `npm` get them: ocluso shims add npm"},
		// Not ways to start the project's program.
		{b.shop, "npm install", hintSkip, ""},
		{b.shop, "go build ./...", hintSkip, ""},
		{b.shop, "ls -la", hintSkip, ""},
		{b.shop, "./notes.txt", hintSkip, ""},
		{b.shop, "./missing", hintSkip, ""},
		{b.shop, "/bin/ls -la", hintSkip, ""},
		{filepath.Join(b.shop, "api"), "../bin/dev", hintSaid, "ocluso: started this way, ../bin/dev gets no keys: ~/shop/.env has references (ocluso://…) that only ocluso fills in. Type instead:\n  ocluso run -- ../bin/dev"},
		{b.shop, "../outside.sh", hintSkip, ""},
		{b.shop, "ocluso run -- node server.js", hintSkip, ""},
		{b.shop, "sudo node server.js", hintSkip, ""},
		// A folder without references.
		{physical(config.Home()), "node server.js", hintNone, ""},
	} {
		got := b.a.startAdvice(c.dir, c.line, false, false)
		if got.code != c.code || got.text != c.text {
			t.Errorf("%q in %s:\n got %d %q\nwant %d %q", c.line, c.dir, got.code, got.text, c.code, c.text)
		}
		if strings.Contains(got.text, "SHOP_STRIPE_KEY") || strings.Contains(got.text, "STRIPE_KEY") {
			t.Errorf("%q: the hint names what is in the file: %q", c.line, got.text)
		}
	}

	// A Makefile or script that says `ocluso run` itself needs no prefix.
	os.WriteFile(filepath.Join(b.shop, "Makefile"), []byte("dev:\n\tocluso run -- node server.js\n"), 0o644)
	os.WriteFile(filepath.Join(b.shop, "bin", "dev"), []byte("#!/bin/sh\nexec ocluso  run -- node server.js\n"), 0o755)
	for _, line := range []string{"make dev", "./bin/dev"} {
		if got := b.a.startAdvice(b.shop, line, false, false); got.code != hintFine || got.text != "" {
			t.Errorf("%s, which starts ocluso itself: %+v", line, got)
		}
	}
	if got := b.a.startAdvice(b.shop, "node server.js", false, false); got.text == "" {
		t.Error("node is still started without it")
	}
	// A linked command gets the keys by itself: nothing to say, and no need to ask again.
	b.link(t, "npm")
	if got := b.a.startAdvice(b.shop, "npm run dev", false, false); got.code != hintFine || got.text != "" {
		t.Errorf("linked npm: %+v", got)
	}
	if got := b.a.startAdvice(b.shop, "npm install", false, false); got.code != hintSkip || got.text != "" {
		t.Errorf("linked npm install: %+v", got)
	}
	// docker hands its --env-file to the container as it is, linked or not.
	b.link(t, "docker")
	if got := b.a.startAdvice(b.shop, "docker compose up", false, false); got.code != hintFine || got.text != "" {
		t.Errorf("linked docker: %+v", got)
	}
	want := "ocluso: started this way, the container gets the text ocluso://… where .env has a key: docker reads that file itself. Type instead:\n" +
		"  ocluso run --file .env -- docker run --env-file {} shop:latest"
	if got := b.a.startAdvice(b.shop, "docker run --env-file .env shop:latest", false, false); got.code != hintSaid || got.text != want {
		t.Errorf("linked docker with --env-file:\n got %q\nwant %q", got.text, want)
	}
	// The shell's PATH must find the link, or the command still gets nothing.
	t.Setenv("PATH", "/usr/bin:/bin")
	if got := b.a.startAdvice(b.shop, "npm run dev", false, true); got.code != hintSaid || !strings.HasSuffix(got.text, "\n  ocluso run -- npm run dev") {
		t.Errorf("linked, but not on PATH: %+v", got)
	}
	t.Setenv("PATH", config.ShimDir()+":/usr/bin:/bin")
	if got := b.a.startAdvice(b.shop, "npm run dev", false, true); got.code != hintFine {
		t.Errorf("linked and on PATH: %+v", got)
	}
}

func TestStartAdviceNotApproved(t *testing.T) {
	b := newHintBox(t, false)
	got := b.a.startAdvice(b.shop, "node server.js", false, false)
	want := "ocluso: started this way, node gets no keys: .env has references (ocluso://…), not keys, and it is not trusted on this machine.\n" +
		"  Review and allow it: ocluso trust      Then: ocluso run -- node server.js"
	if got.code != hintSaid || got.text != want {
		t.Errorf("got %d %q\nwant %q", got.code, got.text, want)
	}
	// Changed since it was approved.
	b.approve(t)
	os.WriteFile(b.env, []byte("PORT=3000\nSTRIPE_KEY=ocluso://OTHER_KEY\n"), 0o600)
	if got := b.a.startAdvice(b.shop, "node server.js", false, false); !strings.Contains(got.text, "and it has changed since you trusted it.\n  Review and allow it: ocluso trust") {
		t.Errorf("changed: %q", got.text)
	}
	// Addresses alone, never approved: another tool may fill them in.
	os.WriteFile(b.env, []byte("STRIPE_KEY=op://Engineering/Stripe/key\n"), 0o600)
	if got := b.a.startAdvice(b.shop, "node server.js", false, false); got.code != hintNone || got.text != "" {
		t.Errorf("another tool's file: %+v", got)
	}
	// A reference ocluso can't use is still no key.
	os.WriteFile(b.env, []byte("STRIPE_KEY=prefix-ocluso://SHOP_STRIPE_KEY\n"), 0o600)
	if got := b.a.startAdvice(b.shop, "node server.js", false, false); got.code != hintSaid || !strings.Contains(got.text, "ocluso run -- node server.js") {
		t.Errorf("unusable reference: %+v", got)
	}
}

// An agent reads what it can do itself, and never the names in the file.
func TestStartAdviceForAgent(t *testing.T) {
	b := newHintBox(t, true)
	b.a.Agent, b.a.AgentName = true, "claude-code"
	got := b.a.startAdvice(config.Home(), "cd shop && node server.js 2>&1 | tail -5", true, false)
	want := "ocluso: this command was started without ocluso, so it got no keys: .env has references (ocluso://NAME) that only ocluso fills in. Run it as: cd shop && ocluso run -- node server.js 2>&1 | tail -5"
	if got.text != want || got.root != b.shop {
		t.Errorf("got %q (%s)\nwant %q", got.text, got.root, want)
	}
	os.WriteFile(b.env, []byte("PORT=3000\nSTRIPE_KEY=ocluso://OTHER_KEY\n"), 0o600)
	got = b.a.startAdvice(b.shop, "node server.js", true, false)
	want = "ocluso: this command got no keys: .env has references (ocluso://NAME), not keys, and it has changed since you trusted it. " +
		"Ask the user to run `ocluso trust` in ~/shop (you cannot approve it), then run it as: ocluso run -- node server.js"
	if got.text != want {
		t.Errorf("got %q\nwant %q", got.text, want)
	}
	if strings.Contains(got.text, "shims add") || strings.Contains(got.text, "OTHER_KEY") {
		t.Errorf("not for an agent: %q", got.text)
	}
}

// A declaration the user approved, without a .env.
func TestStartAdviceProject(t *testing.T) {
	a, _, _ := testApp(t)
	shop := filepath.Join(physical(config.Home()), "shop")
	os.MkdirAll(shop, 0o755)
	write := func(text string) {
		t.Helper()
		p := filepath.Join(shop, project.FileName)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		proj, err := project.Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error { tr.Allow(proj, a.Now()); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.update(func(f *store.File) error {
		f.Tokens = append(f.Tokens, &store.Token{Name: "STRIPE_KEY", Env: []string{"STRIPE_KEY"}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	write("tokens = [\"STRIPE_KEY\"]\n")
	got := a.startAdvice(shop, "node server.js", false, false)
	want := "ocluso: started this way, node gets none of the keys this project asks for in .ocluso.toml. Type instead:\n  ocluso run -- node server.js"
	if got.code != hintSaid || got.text != want {
		t.Errorf("got %d %q\nwant %q", got.code, got.text, want)
	}
	// The file says whom its keys are for: node is not asked about again.
	write("tokens = [\"STRIPE_KEY\"]\ncommands = [\"tofu\"]\n")
	if got := a.startAdvice(shop, "node server.js", false, false); got.code != hintFine || got.text != "" {
		t.Errorf("keys for tofu only: %+v", got)
	}
	// Not approved: `ocluso run` and the linked commands say that themselves.
	os.WriteFile(filepath.Join(shop, project.FileName), []byte("tokens = [\"STRIPE_KEY\", \"OTHER\"]\n"), 0o600)
	if got := a.startAdvice(shop, "node server.js", false, false); got.code != hintNone || got.text != "" {
		t.Errorf("not approved: %+v", got)
	}
}

func TestStartHintCommand(t *testing.T) {
	b := newHintBox(t, true)
	errb := b.a.Stderr.(interface{ String() string })
	t.Chdir(b.shop)
	if code := b.a.Run([]string{"_start-hint", "node server.js"}); code != hintSaid || !strings.HasPrefix(errb.String(), "ocluso: started this way, node gets no keys") || !strings.HasSuffix(errb.String(), "ocluso shims add node\n") {
		t.Errorf("exit %d: %q", code, errb.String())
	}
	if n := strings.Count(errb.String(), "\n"); n != 2 {
		t.Errorf("%d lines, want 2: %q", n, errb.String())
	}
	before := errb.String()
	t.Setenv(noStartHint, "1")
	if code := b.a.Run([]string{"_start-hint", "node server.js"}); code != hintNone || errb.String() != before {
		t.Errorf("switched off: exit %d, %q", code, errb.String()[len(before):])
	}
}

// After a command of an agent's failed, its hook says the same, once.
func TestHintOnceStartedWithout(t *testing.T) {
	b := newHintBox(t, true)
	b.a.Agent, b.a.AgentName = true, "claude-code"
	in := map[string]any{"session_id": "s1", "cwd": b.shop, "tool_input": map[string]any{"command": "node server.js"}, "error": "Error: Invalid API Key provided"}
	got := b.a.hintOnce(in, true)
	if !strings.HasPrefix(got, "ocluso: this command was started without ocluso") || !strings.HasSuffix(got, "Run it as: ocluso run -- node server.js") {
		t.Errorf("first failure: %q", got)
	}
	if again := b.a.hintOnce(in, true); again != "" {
		t.Errorf("said twice: %q", again)
	}
	in["tool_input"] = map[string]any{"command": "ls nothing-here"}
	in["session_id"] = "s2"
	if got := b.a.hintOnce(in, true); got != "" {
		t.Errorf("not a way to start a program: %q", got)
	}
	in["tool_input"] = map[string]any{"command": "ocluso run -- node server.js"}
	if got := b.a.hintOnce(in, true); got != "" {
		t.Errorf("started through ocluso: %q", got)
	}
}
