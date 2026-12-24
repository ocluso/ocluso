package commitcheck

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/redact"
)

func TestCommand(t *testing.T) {
	const pw = "Kx7!vmQ2pLw9"
	const long = "aB3dE5gH7jK9mN1pQ3sT5vW7"
	stored := "zz" + long + "Y8"
	f := NewFinder([]redact.Secret{{Name: "MINE", Value: stored}})
	for cmd, want := range map[string]string{
		"PGPASSWORD=" + pw + " psql -h db.acme.com":     "PGPASSWORD=" + pw,
		"export MYSQL_PWD='" + pw + "'; mysql":          "MYSQL_PWD=" + pw,
		"sshpass -p '" + pw + "' ssh root@1.2.3.4":      "ssh password=" + pw,
		"mysql -h db.acme.com -u root -p" + pw + " app": "MySQL password=" + pw,
		"mysql -p" + pw:                                               "MySQL password=" + pw,
		"mysql --password=" + pw + " app":                             "--password=" + pw,
		"curl -u admin:" + pw + " https://x.io":                       "password for curl=" + pw,
		`curl -H "Authorization: Bearer ` + long + `" https://x.io`:   "Authorization header=" + long,
		"curl -H 'X-Api-Key: " + long + "' https://x.io":              "X-Api-Key header=" + long,
		"psql postgres://app:" + pw + "@db.acme.com:5432/app":         "password in an address=" + pw,
		`curl -d '{"user":"a","password":"` + pw + `"}' https://x.io`: "password=" + pw,
		`curl -d "{\"client-secret\":\"` + pw + `\"}" https://x.io`:   "client-secret=" + pw,
		"tool --client-secret " + pw:                                  "--client-secret=" + pw,
		"deploy " + stored:                                            "MINE=" + stored,
		"ACME_TOKEN=" + stored + " deploy":                            "MINE=" + stored, // once, under the name it has in ocluso
		"A_TOKEN=" + long + " B_SECRET=" + pw + " x":                  "A_TOKEN=" + long + ",B_SECRET=" + pw,
		// Not keys.
		"PGPASSWORD=$PGPASSWORD psql": "", "PGPASSWORD=postgres psql": "", "PGPASSWORD=\"$(cat f)\" psql": "",
		`curl -H "Authorization: Bearer $TOKEN" https://x.io`: "", "curl -u \"me:$PASS\" https://x.io": "",
		"MAX_TOKENS=1234abcd run": "", "TOKEN_FILE=abc12345 run": "", "API_KEY=<your-key-1> run": "", "API_KEY=your-api-key-1 run": "",
		"docker run --name mysql -p3306:3306 mysql": "", "mysql --port=33061234 -p": "", "docker build --secret id=npm1,src=.npmrc .": "",
		"psql postgres://app:" + pw + "@localhost:5432/app": "", "psql postgres://app:" + pw + "@127.0.0.1/app": "",
		"git push https://github.com/a/b": "", "npm run test:*": "", "gh auth token": "", "docker login --password-stdin": "",
		"KEY_PASSWORD=/run/secrets/pw1 x": "", "tool --token ~/token1.txt": "", "curl -H 'Authorization: Bearer short1' x": "",
		"GITHUB_TOKEN=ghp_... gh": "", "": "", `TOKEN_METADATA="GCS_BUCKET_TOKEN"`: "",
		"gpg-agent --allow-preset-passphrase --default-cache-ttl=31536000": "", `echo "docker://${IMAGE}:4-githubaction@${DIGEST}"`: "",
		`[[ "$U" =~ https://([[:alnum:]_:]+)@github.com/(.*)$ ]]`: "",
		"OAUTH2_TOKEN_ENDPOINT=auth2.acme.io run":                 "", "TOKEN_HOST=auth2.acme.io run": "", "OIDC_TOKEN_URI=urn1:acme:token x": "",
		`curl -d '{"tokenEndpoint":"auth2.acme.io/x"}' https://x.io`: "", `curl -d '{"token_scope":"repo,gist2"}' https://x.io`: "",
	} {
		var got []string
		for _, x := range f.Command(cmd) {
			got = append(got, x.Name()+"="+cmd[x.Start:x.End])
		}
		if s := strings.Join(got, ","); s != want {
			t.Errorf("%s\n got %q\nwant %q", cmd, s, want)
		}
	}
}

func FuzzCommand(f *testing.F) {
	f.Add(`A_TOKEN="x`)
	f.Add("sshpass -p '''")
	find := NewFinder(nil)
	f.Fuzz(func(t *testing.T, s string) {
		end := 0
		for _, x := range find.Command(s) {
			if x.Start < end || x.End <= x.Start || x.End > len(s) {
				t.Fatalf("bad span %v in %q", x, s)
			}
			end = x.End
		}
	})
}

// commit-check looks for passwords in commands in the files that hold them.
func TestCommandFiles(t *testing.T) {
	const pw = "Kx7!vmQ2pLw9"
	gh := "gh" + "p_q8Zt3LmN7vXc2RbW5yKdA4sF6gH9jP1uE0oT"
	diff := func(file string, lines ...string) string {
		return fmt.Sprintf("diff --git a/x b/x\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n+%s\n", file, len(lines), strings.Join(lines, "\n+"))
	}
	psql := "PGPASSWORD=" + pw + " psql -h db.acme.com"
	for _, c := range []struct {
		diff  string
		want  string // file:line kind, of each hit
		allow int
	}{
		{diff("scripts/backup.sh", "set -e", psql), "scripts/backup.sh:2 PGPASSWORD in a command", 0},
		{diff("Makefile", "db:", "\tmysql -u root -p"+pw+" app"), "Makefile:2 MySQL password in a command", 0},
		{diff("docker/Dockerfile.prod", "RUN sshpass -p '"+pw+"' scp a b:"), "docker/Dockerfile.prod:1 ssh password in a command", 0},
		{diff(".github/workflows/ci.yml", "    - run: |", `        curl -H "Authorization: Bearer aB3dE5gH7jK9mN1pQ3sT" x`), ".github/workflows/ci.yml:2 Authorization header in a command", 0},
		{diff(".gitlab-ci.yml", "  script: tool --password="+pw), ".gitlab-ci.yml:1 --password in a command", 0},
		{diff("package.json", `    "seed": "psql postgres://app:`+pw+`@db.acme.com/app"`), "package.json:1 password in an address", 0},
		{diff("justfile", "seed:", "  "+psql), "justfile:2 PGPASSWORD in a command", 0},
		{diff("bin/deploy", "#!/usr/bin/env bash", psql), "bin/deploy:2 PGPASSWORD in a command", 0},
		{diff("dotfiles/.zshrc", "export "+psql), "dotfiles/.zshrc:1 PGPASSWORD in a command", 0},
		{diff("Makefile", "push:", "\tdocker login -u ci -p "+pw+" $(REGISTRY)"), "Makefile:2 registry password in a command", 0},
		{diff("deploy.sh", "podman login --username ci -p '"+pw+"' quay.io"), "deploy.sh:1 registry password in a command", 0},
		{diff("deploy.sh", "docker login -u ci -p \"$REGISTRY_PASSWORD\" x", "docker login -u ci --password-stdin x", "docker run -p 8080:80 nginx"), "", 0},
		// CI settings: a generated password counts, a throwaway one doesn't.
		{diff(".gitlab-ci.yml", "variables:", "  POSTGRES_PASSWORD: "+pw+"aZ3x9Qw", "  MYSQL_PASSWORD: postgres", "  REDIS_PASSWORD: $CI_REDIS_PASSWORD"),
			".gitlab-ci.yml:2 POSTGRES_PASSWORD in a command", 0},
		{diff(".github/workflows/ci.yml", "    env:", `      DB_PASSWORD: "`+pw+`aZ3x9Qw" # for the e2e database`, "      API_TOKEN: ${{ secrets.API_TOKEN }}", "      PASSWORD: Passw0rdAdmin"),
			".github/workflows/ci.yml:2 DB_PASSWORD in a command", 0},
		{diff(".github/workflows/ci.yml", "        with:", "          password: "+pw+"aZ3x9Qw", "          token_endpoint: https://auth.acme.io/x"), ".github/workflows/ci.yml:2 password in a command", 0},
		{diff(".github/workflows/fossa.yml", "          fossa-api-key: 3f9a"+pw+"aZ3x9Qw"), ".github/workflows/fossa.yml:1 fossa-api-key in a command", 0},
		{diff("deploy/values.yaml", "  POSTGRES_PASSWORD: "+pw+"aZ3x9Qw"), "", 0},
		// A key with a format is reported once, as what it is.
		{diff("deploy.sh", "GITHUB_TOKEN="+gh+" gh release create"), "deploy.sh:1 GitHub token", 0},
		// Not commands, or not meant to be found.
		{diff("bin/tool", "#!/usr/bin/env python3", psql), "", 0},
		{diff("README.md", "```sh", psql, "```"), "", 0},
		{diff("docs/setup.sh", psql), "", 0},
		{diff("scripts/test/seed.sh", psql), "", 0},
		{diff("config.yml", psql), "", 0},
		{diff("run.sh", psql+" # ocluso:allow"), "", 1},
		{diff("run.sh", "PGPASSWORD=$PGPASSWORD psql", `curl -H "Authorization: Bearer ${{ secrets.TOKEN }}" x`, "mysql -u root -p app"), "", 0},
		{diff("run.sh", psql+" "+strings.Repeat("-v ", 2000)), "", 0},
	} {
		s, err := NewFinder(nil).ReadDiff(strings.NewReader(c.diff), nil)
		var got []string
		for _, h := range s.Hits {
			got = append(got, fmt.Sprintf("%s:%d %s", h.File, h.Line, h.Kind))
		}
		if g := strings.Join(got, ", "); err != nil || g != c.want || s.Allowed != c.allow {
			t.Errorf("%s\n got %q (%d allowed) %v\nwant %q", c.diff[:min(len(c.diff), 80)], g, s.Allowed, err, c.want)
		}
	}
}

func TestCommandFile(t *testing.T) {
	for path, want := range map[string]bool{
		"a.sh": true, "x/y.BASH": true, "Makefile": true, "src/GNUmakefile": true, "rules.mk": true, "Dockerfile": true,
		"Containerfile.dev": true, "api.dockerfile": true, ".github/workflows/release.yaml": true, ".circleci/config.yml": true,
		"Jenkinsfile": true, ".envrc": true, "package.json": true, "Justfile": true, "action.yml": true,
		"README.md": false, "main.go": false, "config.yml": false, "package-lock.json": false, ".github/dependabot.yml": false,
		"sh": false, "Makefile.common": true, "flash": false,
	} {
		if commandFile(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
	for line, want := range map[string]bool{
		"#!/bin/sh": true, "#!/usr/bin/env bash": true, "#! /bin/zsh -e": true, "#!/usr/bin/env -S bash -eu": true,
		"#!/usr/bin/env python3": false, "#!/opt/crash": false, "#!/usr/bin/node": false,
	} {
		if shebangRe.MatchString(line) != want {
			t.Errorf("%s: want %v", line, want)
		}
	}
}

func TestCI(t *testing.T) {
	for path, want := range map[string]string{
		".github/workflows/ci.yml": "github", "sub/.github/workflows/a.yaml": "github", "action.yml": "github",
		".gitlab-ci.yml": "gitlab", ".circleci/config.yml": "circleci", ".buildkite/pipeline.yml": "buildkite",
		"Jenkinsfile": "other", "bitbucket-pipelines.yml": "other",
		"Makefile": "", "config/app.yaml": "", ".github/dependabot.yml": "",
	} {
		if got := CI(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}
