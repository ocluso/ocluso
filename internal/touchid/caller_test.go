//go:build testkeyring

package touchid

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A signed helper that refuses its caller says so in its own words, and ocluso
// passes that on instead of "the helper did not work".
func TestHelperRefusesCaller(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ocluso-touch-id")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"error\":\"not-ocluso\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCLUSO_TEST_TOUCHID", bin)
	for _, do := range []string{"open", "confirm"} {
		if _, err := call(request{Do: do}, 10*time.Second); !errors.Is(err, ErrNotOcluso) {
			t.Fatalf("%s: got %v, want ErrNotOcluso", do, err)
		}
	}
}
