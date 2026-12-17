//go:build testkeyring

package cli

import "os"

// The tests can't use sudo. Their policy folder belongs to the user running
// them, which the test build of the policy package counts as root.
func init() {
	if os.Getenv("OCLUSO_TEST_POLICY") == "" {
		return
	}
	installAsRoot = func(src, dst string, remove bool) error {
		if remove {
			return os.Remove(dst)
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	}
}
