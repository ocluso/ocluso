//go:build !testkeyring

package touchid

func testHelper() string { return "" }

// helperEnv is empty: nothing in the caller's environment can change what the
// helper does.
func helperEnv() []string { return []string{} }

func testCopies() ([]string, bool) { return nil, false }

func testFresh() bool { return false }
