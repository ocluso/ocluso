//go:build !testkeyring

package cli

func testBin() string { return "" }

func testEnv(string) bool { return false }

func testHolderSocket() string { return "" }

func testSealStore() string { return "" }

func testNoSeal() bool { return false }
