//go:build !darwin || !cgo

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "ocluso-holder: the key holder needs macOS, built with cgo; elsewhere use the broker (ocluso broker)")
	os.Exit(2)
}
