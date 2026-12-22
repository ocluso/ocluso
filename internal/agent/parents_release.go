//go:build !testkeyring

package agent

func ignoreParents() bool { return false }

func testProcs() (procs, int, bool) { return procs{}, 0, false }
