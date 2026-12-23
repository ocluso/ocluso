package programs

import (
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"syscall"
	"time"
)

func changed(st *syscall.Stat_t) int64 { return st.Ctimespec.Nano() }

var (
	teamRe = regexp.MustCompile(`(?m)^TeamIdentifier=([A-Z0-9]{10})$`)
	idRe   = regexp.MustCompile(`(?m)^Identifier=([A-Za-z0-9._-]+)$`)
)

// signer is the team and identifier of a program signed with a Developer ID,
// after checking the signature, or "". Homebrew's own builds have none.
var signer = func(file string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const developerID = `=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`
	if exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "-R", developerID, file).Run() != nil {
		return ""
	}
	var out bytes.Buffer
	c := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", "--verbose=2", file)
	c.Stderr = &out
	if c.Run() != nil {
		return ""
	}
	team, id := teamRe.FindStringSubmatch(out.String()), idRe.FindStringSubmatch(out.String())
	if team == nil || id == nil {
		return ""
	}
	return team[1] + "/" + id[1]
}
