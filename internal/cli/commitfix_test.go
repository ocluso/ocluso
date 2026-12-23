package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
)

func TestFixNames(t *testing.T) {
	x := &fixer{}
	for kind, want := range map[string]string{
		"registry password in a command": "REGISTRY_PASSWORD",
		"ssh password in a command":      "SSHPASS",
		"MySQL password in a command":    "MYSQL_PWD",
		"PGPASSWORD in a command":        "PGPASSWORD",
		"fossa-api-key in a command":     "FOSSA_API_KEY",
		"--password in a command":        "PASSWORD",
		"X-Api-Key header in a command":  "X_API_KEY",
		"GitHub token":                   "GITHUB_TOKEN",
		"private key (base64)":           "PRIVATE_KEY_BASE64",
		"password in an address":         "DATABASE_URL",
	} {
		if got := x.name(commitcheck.Hit{Kind: kind}); got != want {
			t.Errorf("%q: %q, want %q", kind, got, want)
		}
	}
	if got := x.name(commitcheck.Hit{Kind: "GitHub token", Token: "MINE"}); got != "MINE" {
		t.Errorf("a stored key keeps its name: %q", got)
	}
}

func TestCommandFixes(t *testing.T) {
	x := &fixer{}
	for _, c := range []struct {
		h        commitcheck.Hit
		has, cmd string
	}{
		{commitcheck.Hit{File: "Makefile", Line: 2, Kind: "registry password in a command", Possible: commitcheck.InCommand}, `"$$REGISTRY_PASSWORD" | … login --password-stdin`, "ocluso add REGISTRY_PASSWORD"},
		{commitcheck.Hit{File: "build/release.mk", Line: 2, Kind: "registry password in a command"}, `"$$REGISTRY_PASSWORD"`, "ocluso add REGISTRY_PASSWORD"},
		{commitcheck.Hit{File: "scripts/push.sh", Line: 3, Kind: "registry password in a command"}, `"$REGISTRY_PASSWORD" | … login`, "ocluso add REGISTRY_PASSWORD"},
		{commitcheck.Hit{File: "scripts/backup.sh", Line: 2, Kind: "PGPASSWORD in a command", Possible: commitcheck.InCommand}, "take PGPASSWORD=… out of the line", "ocluso add PGPASSWORD"},
		{commitcheck.Hit{File: "deploy.sh", Line: 4, Kind: "ssh password in a command"}, "sshpass -e", "ocluso add SSHPASS"},
		{commitcheck.Hit{File: "deploy.sh", Line: 5, Kind: "GitHub token", Token: "GH_DEPLOY"}, "It is your stored GH_DEPLOY", ""},
	} {
		fix, cmd := x.commandFix(c.h)
		if !strings.Contains(fix, c.has) || cmd != c.cmd || !strings.Contains(fix, "ocluso run -t") {
			t.Errorf("%+v: %q, %q", c.h, fix, cmd)
		}
	}
}

func TestCIFixes(t *testing.T) {
	for _, c := range []struct {
		ci, name, has, cmd string
		stored             bool
	}{
		{"github", "GITHUB_TOKEN", "${{ secrets.GH_TOKEN }}", "gh secret set GH_TOKEN", false},
		{"github", "NPM_TOKEN", "Settings > Secrets and variables > Actions", "gh secret set NPM_TOKEN", true},
		{"github", "NPM_TOKEN", "ask for Touch ID", "gh secret set NPM_TOKEN", true},
		{"gitlab", "POSTGRES_PASSWORD", "Settings > CI/CD > Variables, masked", "", false},
		{"circleci", "API_KEY", "Environment Variables", "", false},
		{"other", "API_KEY", "your CI's secret settings", "", false},
	} {
		fix, cmd := ciFix(c.ci, c.name, c.stored)
		if !strings.Contains(fix, c.has) || cmd != c.cmd || !strings.Contains(fix, "runs without ocluso") || strings.Contains(fix, "ocluso add") == c.stored {
			t.Errorf("%+v: %q, %q", c, fix, cmd)
		}
	}
}

func TestSettingName(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ci.yml"), []byte("env:\n  gh-token: x\n  - 'NPM_TOKEN': y\nexport A_KEY=z\n  run: make\n"), 0o644)
	x := &fixer{top: dir}
	for line, want := range map[int]string{2: "GH_TOKEN", 3: "NPM_TOKEN", 4: "A_KEY", 5: "RUN", 9: ""} {
		if got := x.settingName(commitcheck.Hit{File: "ci.yml", Line: line}); got != want {
			t.Errorf("line %d: %q, want %q", line, got, want)
		}
	}
}
