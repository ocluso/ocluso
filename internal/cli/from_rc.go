package cli

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
)

// valueFromRC returns the value assigned at FILE:LINE, for `add --from-rc`.
// Only lines that the rc scan reports can be read, so this is not a way to read
// arbitrary files. The file is never edited.
func valueFromRC(ref string) (string, error) {
	i := strings.LastIndexByte(ref, ':')
	if i < 0 {
		return "", usagef("--from-rc expects FILE:LINE as listed by `ocluso cleanup --dry-run`")
	}
	line, err := strconv.Atoi(ref[i+1:])
	if err != nil {
		return "", usagef("--from-rc expects FILE:LINE as listed by `ocluso cleanup --dry-run`")
	}
	for _, f := range rcscan.Scan(config.Home()) {
		if f.File != filepath.Clean(ref[:i]) || f.Line != line {
			continue
		}
		if f.Kind != "literal" {
			return "", fmt.Errorf("%s is set by a command, so there is no value to import", f.Name)
		}
		// The scanner is not a shell: refuse anything a shell would treat specially.
		if f.Trailing || strings.ContainsAny(f.Value, " \t$\\'\"`;&|<>()") {
			return "", fmt.Errorf("the value of %s uses shell syntax ocluso can't import; add it by hand", f.Name)
		}
		return f.Value, nil
	}
	return "", fmt.Errorf("no exported token at %s; the file may have changed (run `ocluso cleanup --dry-run`)", ref)
}
