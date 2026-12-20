package holder

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// The CLI is built without cgo, so it checks the holder's signature with
// Apple's codesign, which takes a pid. The pid is the one the kernel recorded
// for the connection; it can't be given to another program while the holder
// keeps the connection open.

const codesign = "/usr/bin/codesign"

var (
	teamOnce sync.Once
	ownTeam  string
	teamRe   = regexp.MustCompile(`(?m)^TeamIdentifier=([A-Z0-9]{10})$`)
)

// OwnTeam is the Team ID this program is signed with, "" when it has none
// (ad hoc, or a build from source).
func OwnTeam() string {
	teamOnce.Do(func() {
		self, err := os.Executable()
		if err != nil {
			return
		}
		var out bytes.Buffer
		cmd := exec.Command(codesign, "-dv", "--verbose=2", self)
		cmd.Stderr = &out
		if cmd.Run() == nil {
			if m := teamRe.FindStringSubmatch(out.String()); m != nil {
				ownTeam = m[1]
			}
		}
	})
	return ownTeam
}

// HolderRequirement is what the real holder is signed with, for team.
func HolderRequirement(team string) string {
	return `anchor apple generic and certificate leaf[subject.OU] = "` + team + `" and identifier "dev.ocluso.holder"`
}

// CheckServer is a check of the holder at the other end of c, made before
// anything is sent: it runs as this user, and when this program is signed
// with a Team ID, it is ocluso's holder signed by the same team. A program
// of the user's that listens in the holder's place gets no request at all.
// An unsigned ocluso has no team to compare with and checks the user only,
// as the holder does the other way round.
func CheckServer(c *net.UnixConn) error {
	pid, uid, err := agent.Peer(c)
	if err != nil {
		return err
	}
	if uid != os.Getuid() {
		return fmt.Errorf("the key holder's socket belongs to another user (%d)", uid)
	}
	team := OwnTeam()
	if team == "" {
		return nil
	}
	return checkPid(pid, HolderRequirement(team))
}

func checkPid(pid int, requirement string) error {
	if pid <= 1 {
		return errors.New("no program at the other end of the key holder's socket")
	}
	var out bytes.Buffer
	cmd := exec.Command(codesign, "--verify", "-R="+requirement, strconv.Itoa(pid))
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the program on the key holder's socket is not ocluso's holder: %s", strings.TrimSpace(out.String()))
	}
	return nil
}
