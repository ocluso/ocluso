//go:build testkeyring

package touchid

import "os"

// Test builds use a stand-in helper. Release builds have no such switch.
func testHelper() string { return os.Getenv("OCLUSO_TEST_TOUCHID") }

func helperEnv() []string {
	return []string{"FAKE_TOUCHID_DIR=" + os.Getenv("FAKE_TOUCHID_DIR"), "OCLUSO_TEST_TEAM=" + os.Getenv("OCLUSO_TEST_TEAM"), "OCLUSO_TEST_APPROVE=" + os.Getenv("OCLUSO_TEST_APPROVE")}
}
