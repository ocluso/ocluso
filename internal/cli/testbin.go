//go:build testkeyring

package cli

import (
	"os"
	"strings"
)

// testBin lets the tests pretend ocluso is installed elsewhere.
func testBin() string { return os.Getenv("OCLUSO_BIN") }

// testEnv says which variables the sender of the log gets besides its own.
func testEnv(k string) bool {
	return strings.HasPrefix(k, "OCLUSO_TEST_") || k == "OCLUSO_KEYRING" || k == "OCLUSO_SERVICE" || k == "OCLUSO_NO_SYSLOG" || k == "FAKE_TOUCHID_DIR"
}

// testHolderSocket points ocluso at a stand-in key holder: a sandbox home is
// too deep for a unix socket's 104 bytes.
func testHolderSocket() string { return os.Getenv("OCLUSO_TEST_HOLDER_SOCKET") }
