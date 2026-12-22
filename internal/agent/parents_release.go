//go:build !testkeyring

package agent

func ignoreParents() bool { return false }

func testWho() (Behind, bool) { return Behind{}, false }
