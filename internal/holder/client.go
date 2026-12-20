package holder

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// ErrNotRunning means nothing answers on the holder's socket.
var ErrNotRunning = errors.New("the key holder isn't running. Turn it on in Ocluso → Settings → Access → Key holder")

// asks says which ops may wait on a person (Touch ID), so get longer.
var asks = map[string]bool{"put": true, "policy": true, "back": true, "remove": true, "ssh-sign": true}

// Call sends one request to the holder at path and returns its answer. An
// answer with Error set is returned as an error too.
func Call(path string, req Request) (Reply, error) {
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isRefused(err) {
			return Reply{}, ErrNotRunning
		}
		return Reply{}, err
	}
	defer c.Close()
	limit := 10 * time.Second
	if asks[req.Op] {
		limit = 3 * time.Minute
	}
	c.SetDeadline(time.Now().Add(limit))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Reply{}, err
	}
	var rep Reply
	if err := json.NewDecoder(io.LimitReader(c, 1<<20)).Decode(&rep); err != nil {
		return Reply{}, errors.New("the key holder gave no answer: " + err.Error())
	}
	if rep.Error != "" {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}

func isRefused(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) {
		var se *os.SyscallError
		if errors.As(op.Err, &se) {
			return se.Syscall == "connect"
		}
	}
	return false
}

// Has reports whether the holder at path keeps name. A holder that isn't
// running keeps nothing.
func Has(path, name string) bool {
	rep, err := Call(path, Request{Op: "list"})
	if err != nil {
		return false
	}
	for _, k := range rep.Keys {
		if k.Name == name {
			return true
		}
	}
	return false
}
