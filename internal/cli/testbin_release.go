//go:build !testkeyring

package cli

import "github.com/ocluso/ocluso/internal/update"

func testBin() string { return "" }

func testEnv(string) bool { return false }

func testHolderSocket() string { return "" }

func testSealStore() string { return "" }

func testReleases() string { return update.Page }

func testNoSeal() bool { return false }
