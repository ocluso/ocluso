package cli

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/keyfile"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// kubeSecret is what a Kubernetes login keeps secret. Azure's AKS writes both
// into kubeconfig, and a client sends both.
type kubeSecret struct {
	Key   string `json:"key,omitempty"` // the private key as one line of base64, without its PEM header
	Token string `json:"token,omitempty"`
}

// maxKubeValue is how much still goes into a keychain as it is: macOS's own
// tool takes 1900 bytes. An RSA key of 4096 bits, which AKS uses, has 3132.
const maxKubeValue = 1800

// boxed reports whether s needs a box of its own (see keyfiles.go).
func (s kubeSecret) boxed() bool {
	return s.Key != "" && s.Token != "" || len(s.Key)+len(s.Token) > maxKubeValue
}

// plain is the value of a login that has no box.
func (s kubeSecret) plain() string { return s.Key + s.Token }

// keyPEM is the private key as a client wants it.
func (s kubeSecret) keyPEM(l *store.KubeLogin) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: l.Key, Bytes: decode64(s.Key)})
}

// openKube returns the login that v, the stored value of t, stands for.
func openKube(t *store.Token, v string) (s kubeSecret, err error) {
	switch {
	case t.Kube.Box != "":
		var b []byte
		if b, err = keyfile.ReadBox(boxPath(t.Kube.Box), v, t.Name); err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err == nil && (s.Key == "") != (t.Kube.Cert == "") {
			err = errors.New("the stored login is damaged")
		}
	case t.Kube.Cert != "":
		s.Key = v
	default:
		s.Token = v
	}
	return s, err
}

// toFind is what to look for in files that may hold a copy of t: v is the
// stored value, which for a login in a box is only the key to that.
func toFind(t *store.Token, v string) string {
	if t.Kube == nil || t.Kube.Box == "" {
		return v
	}
	s, err := openKube(t, v)
	if err != nil {
		return v
	}
	return firstNonEmpty(s.Token, s.Key)
}

// fetchKube reads a login from where it is kept.
func (a *App) fetchKube(t *store.Token) (s kubeSecret, err error) {
	kr, err := a.keyring()
	if err != nil {
		return s, err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return s, err
	}
	return openKube(t, v)
}

// writeKubeBox puts s into a new box for the login called name.
func writeKubeBox(name, key string, s kubeSecret) (box string, err error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	box = newBox(name)
	return box, keyfile.WriteBox(boxPath(box), key, name, b)
}

// replaceKubeBox gives a login a new box with the same key to it, so that there
// is no moment at which the two don't fit.
func (a *App) replaceKubeBox(name string, u *kubeUser, noAgents bool) error {
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	key, err := kr.Fetch(name)
	if err != nil {
		return err
	}
	box, err := writeKubeBox(name, key, u.secret)
	if err != nil {
		return err
	}
	old := ""
	u.login.Box = box
	if err := a.updateKube(name, u, noAgents, false, func(t *store.Token) {
		old = t.Kube.Box
		t.Renew(a.Now().UTC())
		t.Cleaned, t.LastCheck, t.CancelledAt = false, nil, nil
		t.ExpiresAt, t.ExpirySource = nil, ""
	}); err != nil {
		os.Remove(boxPath(box))
		return err
	}
	if old != "" {
		os.Remove(boxPath(old))
	}
	a.audit(audit.Entry{Event: "rotate", Via: "cli", Tokens: []string{name}})
	return nil
}
