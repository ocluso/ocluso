//go:build testkeyring

package touchid

import (
	"os"
	"path/filepath"
)

// Test builds use a stand-in helper. Release builds have no such switch.
func testHelper() string { return os.Getenv("OCLUSO_TEST_TOUCHID") }

func helperEnv() []string {
	return []string{"FAKE_TOUCHID_DIR=" + os.Getenv("FAKE_TOUCHID_DIR"), "OCLUSO_TEST_TEAM=" + os.Getenv("OCLUSO_TEST_TEAM"), "OCLUSO_TEST_APPROVE=" + os.Getenv("OCLUSO_TEST_APPROVE"),
		"OCLUSO_TEST_TIE=" + os.Getenv("OCLUSO_TEST_TIE"), "OCLUSO_TEST_KEYCHAIN=" + os.Getenv("OCLUSO_TEST_KEYCHAIN")}
}

// testCopies: tests must not find, and run, what is installed on this Mac.
func testCopies() ([]string, bool) { return filepath.SplitList(os.Getenv("OCLUSO_TEST_COPIES")), true }

// testFresh: the tests change the stand-in helper between two commands.
func testFresh() bool { return true }
