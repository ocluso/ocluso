// Package approve asks a company's server whether an AI agent may use a key.
// docs/APPROVALS.md has the protocol. Whatever is not a clear yes is a no.
package approve

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/standin"
)

// Request is everything that is sent: never a value, arguments or a folder.
type Request struct {
	ID      string `json:"id"`
	Device  string `json:"device"` // the id from the activity log
	User    string `json:"user"`
	Key     string `json:"key"`
	Agent   string `json:"agent"`
	Program string `json:"program"`
	At      string `json:"at"`
}

var progRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)

// Program is the name of a program as it may be sent. As in the activity log,
// only if there is such a program: anything else could be a key in the wrong
// place.
func Program(file string) string {
	if p := filepath.Base(file); progRe.MatchString(p) {
		if _, err := exec.LookPath(file); err == nil {
			return p
		}
	}
	return "another program"
}

// Agent is an agent's name as it may be sent: one ocluso knows. Others can be
// any text.
func Agent(name string) string {
	if agent.Known(name) {
		return name
	}
	return "another agent"
}

// NewID makes the id of a request.
func NewID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Answer is what the server says.
type Answer struct {
	ID    string `json:"id"`
	State string `json:"state"` // waiting, approved, declined or expired
	By    string `json:"by"`
	Until string `json:"until"` // only looked at if approved
}

// Server is where requests go.
type Server struct {
	base, host, token string
	tr                *http.Transport
}

const (
	maxAnswer = 16 << 10
	perCall   = 10 * time.Second
	// How often in a row the server may be away while a person decides.
	maxLost = 5
)

// Open prepares the connection: the same verified TLS, proxy and company
// certificates as for the activity log.
func Open(at, token string, ca []byte) (*Server, error) {
	u, err := standin.ParseBase(at)
	if err != nil {
		return nil, err
	}
	tr, err := standin.Transport(ca)
	if err != nil {
		return nil, err
	}
	return &Server{base: u.String() + "/v1/requests", host: u.Host, token: token, tr: tr}, nil
}

func (s *Server) Close() { s.tr.CloseIdleConnections() }

// lost means that the server could not be asked just now.
type lost struct{ error }

// Wait sends q and waits for a person's answer until ctx ends. Sent before, it
// is the same request again: the server knows its id. sent is called once the
// server has it.
func (s *Server) Wait(ctx context.Context, q Request, every time.Duration, sent func()) (Answer, error) {
	body, err := json.Marshal(q)
	if err != nil {
		return Answer{}, err
	}
	a, err := s.call(ctx, http.MethodPost, s.base, body, q.ID)
	if err != nil {
		return Answer{}, err
	}
	sent()
	for away := 0; a.State == "waiting"; {
		select {
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		case <-time.After(every):
		}
		now, err := s.call(ctx, http.MethodGet, s.base+"/"+q.ID, nil, q.ID)
		if err == nil {
			a, away = now, 0
			continue
		}
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		var l lost
		if away++; !errors.As(err, &l) || away == maxLost {
			return Answer{}, err
		}
	}
	return a, nil
}

// cause is the last part of a network error, without addresses and ports.
func cause(err error) error {
	var op *net.OpError
	for errors.As(err, &op) && op.Err != nil {
		err = op.Err
	}
	return err
}

func (s *Server) call(ctx context.Context, method, to string, body []byte, id string) (a Answer, err error) {
	ctx, cancel := context.WithTimeout(ctx, perCall)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
	if err != nil {
		return a, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "ocluso")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	// The transport itself, not a client: it follows no redirects.
	r, err := s.tr.RoundTrip(req)
	if err != nil {
		return a, lost{fmt.Errorf("%s can't be reached: %w", s.host, cause(err))}
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, maxAnswer+1))
	switch c := r.StatusCode; {
	case c == http.StatusTooManyRequests:
		return a, lost{fmt.Errorf("%s got too many requests (429). Wait ten minutes before you try again", s.host)}
	case c/100 == 5:
		return a, lost{fmt.Errorf("%s answered %d", s.host, c)}
	case c/100 == 3:
		return a, fmt.Errorf("%s answered %d (a redirect, which is not followed)", s.host, c)
	case c == http.StatusUnauthorized || c == http.StatusForbidden:
		return a, fmt.Errorf("%s answered %d (is approve_token right?)", s.host, c)
	case c != http.StatusOK:
		return a, fmt.Errorf("%s answered %d", s.host, c)
	case err != nil:
		return a, lost{fmt.Errorf("%s stopped halfway through its answer", s.host)}
	}
	// What the server wrote is not repeated here: it could be anything.
	why := ""
	if len(b) > maxAnswer {
		why = "it is too long"
	} else if json.Unmarshal(b, &a) != nil {
		why = "it is not what ocluso expects"
	} else if a.ID != id {
		why = "it is for another request"
	} else if a.State == "approved" {
		if until, err := time.Parse(time.RFC3339, a.Until); err != nil {
			why = "it does not say until when"
		} else if !until.After(time.Now()) {
			why = "the approval has ended already. Is this computer's clock right?"
		}
	} else if a.State != "waiting" && a.State != "declined" && a.State != "expired" {
		why = "its state is unknown"
	}
	if why != "" {
		return Answer{}, fmt.Errorf("the answer from %s does not count: %s", s.host, why)
	}
	return a, nil
}
