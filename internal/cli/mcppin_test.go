package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
)

func TestUnpinnedMCPPackage(t *testing.T) {
	for _, c := range []struct {
		argv     string
		unpinned bool
	}{
		{"npx -y @acme/mcp-server", true},
		{"npx -y @acme/mcp-server@latest", true},
		{"npx -y @acme/mcp-server@^1.2.0", true},
		{"npx -y @acme/mcp-server@1.2.0", false},
		{"npx --yes acme-mcp@2.0.1-beta.3", false},
		{"npx -y --package=@acme/mcp@1.0.0 acme-mcp", false},
		{"npx -y -p @acme/mcp acme-mcp", true},
		{"/opt/homebrew/bin/npx -y github:acme/mcp", true},
		{"npx -y github:acme/mcp#0123456789abcdef0123456789abcdef01234567", false},
		{"pnpm dlx acme-mcp", true},
		{"bunx acme-mcp@1.0.0", false},
		{"npm exec -y -- acme-mcp", true},
		{"uvx mcp-server-fetch", true},
		{"uvx mcp-server-fetch==0.6.2", false},
		{"uvx mcp-server-fetch@0.6.2", false},
		{"uvx --from mcp-server-git>=0.6 mcp-server-git", true},
		{"uvx --python 3.12 --from mcp-server-git==0.6.2 mcp-server-git", false},
		{"uv tool run acme-mcp", true},
		{"pipx run --spec acme-mcp==1.0 acme", false},
		{"node ./server.js", false},
		{"npx -y ./local-server", false},
		{"docker run -i acme/mcp", false},
	} {
		got := unpinnedReason(strings.Fields(c.argv)) != ""
		if got != c.unpinned {
			t.Errorf("%q: unpinned = %v, want %v", c.argv, got, c.unpinned)
		}
	}
}

// The version to pin comes from npx's own cache, when it has the package.
func TestUnpinnedSuggestsCachedVersion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if config.Home() != home {
		t.Skip("config.Home doesn't follow HOME here")
	}
	d := filepath.Join(home, ".npm", "_npx", "abc123", "node_modules", "@acme", "mcp")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"@acme/mcp","version":"1.4.2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := unpinnedReason([]string{"npx", "-y", "@acme/mcp"}); !strings.Contains(r, "@acme/mcp@1.4.2") {
		t.Fatalf("no version from the cache: %s", r)
	}
	if r := unpinnedReason([]string{"npx", "-y", "@acme/other"}); !strings.Contains(r, "@acme/other@1.2.3") {
		t.Fatalf("a made-up example was expected: %s", r)
	}
}
