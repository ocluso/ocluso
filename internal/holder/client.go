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

// badRequest is the holder's answer to a request it can't read, such as one
// with a field that came after it.
const badRequest = "bad request"

// asks says which ops may wait on a person (Touch ID), so get longer.
var asks = map[string]bool{"put": true, "policy": true, "back": true, "remove": true, "raw": true, "ssh-sign": true}

// Client talks to the holder at Path. Check, if set, looks at the program at
// the other end before anything is sent (CheckServer).
type Client struct {
	Path  string
	Check func(*net.UnixConn) error
}

// Call sends one request to the holder at path, without checking who answers
// (tests), and returns its answer.
func Call(path string, req Request) (Reply, error) { return Client{Path: path}.Call(req) }

// Has reports whether the holder at path keeps name, without checking who
// answers (tests).
func Has(path, name string) bool { return Client{Path: path}.Has(name) }

// Call sends one request and returns the answer. An answer with Error set is
// returned as an error too.
func (cl Client) Call(req Request) (Reply, error) {
	conn, err := net.DialTimeout("unix", cl.Path, 3*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isRefused(err) {
			return Reply{}, ErrNotRunning
		}
		return Reply{}, err
	}
	c := conn.(*net.UnixConn)
	defer c.Close()
	if cl.Check != nil {
		if err := cl.Check(c); err != nil {
			return Reply{}, err
		}
	}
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
	if rep.Error == badRequest {
		return rep, errors.New("the running key holder doesn't know this request: it is from another version than this ocluso. Update both, then turn the key holder off and on in Ocluso → Settings → Access")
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

// Has reports whether the holder keeps name. A holder that isn't running
// keeps nothing.
func (cl Client) Has(name string) bool {
	rep, err := cl.Call(Request{Op: "list"})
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
