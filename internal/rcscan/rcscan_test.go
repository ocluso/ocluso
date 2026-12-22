package rcscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
)

func TestScan(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte(`
export PATH="$HOME/bin:$PATH"
export GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789
export OPENAI_API_KEY="sk-proj-abcdefghijklmnop"
export ANTHROPIC_API_KEY=$(security find-generic-password -s anthropic -w)
export SSH_AUTH_SOCK=/tmp/agent.sock
export MY_TOKEN_PATH=/etc/token
export EDITOR=vim
export OAUTH2_TOKEN_ENDPOINT=auth2.acme-internal.io
export TOKEN_HOST=auth2.acme-internal.io
export GITHUB_TOKEN_URL=$(cat ~/.gh-url)
# export OLD_TOKEN=ghp_commentedout000000000000000000000000
source ~/.secrets.sh
# >>> ocluso >>>
[ -r /x/init.sh ] && . /x/init.sh
# <<< ocluso <<<
`), 0o644)
	os.WriteFile(filepath.Join(home, ".secrets.sh"), []byte("DATADOG_API_KEY='0123456789abcdef0123'\nexport DATADOG_API_KEY\n"), 0o644)
	fs := Scan(home)
	got := map[string]string{}
	for _, f := range fs {
		got[f.Name] = f.Kind
	}
	want := map[string]string{"GITHUB_TOKEN": "literal", "OPENAI_API_KEY": "literal", "ANTHROPIC_API_KEY": "command-substitution", "DATADOG_API_KEY": "literal"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q (all: %v)", k, got[k], v, got)
		}
	}
	for _, k := range []string{"PATH", "SSH_AUTH_SOCK", "MY_TOKEN_PATH", "EDITOR", "OLD_TOKEN", "OAUTH2_TOKEN_ENDPOINT", "TOKEN_HOST", "GITHUB_TOKEN_URL"} {
		if _, ok := got[k]; ok {
			t.Errorf("false positive %s", k)
		}
	}
	if len(FilesWithFindings(fs)) != 2 {
		t.Errorf("files: %v", FilesWithFindings(fs))
	}
}

// A name alone makes a possible key; a known format a sure one.
func TestPossible(t *testing.T) {
	home := t.TempDir()
	body := strings.Repeat("aB3dE5gH7jK9", 3)
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export GITHUB_TOKEN=ghp_"+body+"\nexport INTERNAL_API_KEY=9f8a"+body+"\n"), 0o644)
	got := map[string]string{}
	for _, f := range Scan(home) {
		got[f.Name] = f.Possible
	}
	if len(got) != 2 || got["GITHUB_TOKEN"] != "" || got["INTERNAL_API_KEY"] != commitcheck.ByName {
		t.Fatalf("%v", got)
	}
	if why, ok := Key("INTERNAL_API_KEY", "9f8a"+body); !ok || why != commitcheck.ByName {
		t.Errorf("Key: %q %v", why, ok)
	}
	if why, ok := Key("GITHUB_TOKEN", "ghp_"+body); !ok || why != "" {
		t.Errorf("Key: %q %v", why, ok)
	}
	if _, ok := Key("EDITOR", "vim"); ok {
		t.Error("EDITOR")
	}
}
