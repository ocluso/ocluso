package touchid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// Standard keys sealed with the helper's own secret (touchid/seal.swift). The
// helper derives one key per keychain item from the secret it ties Touch ID
// keys with, and seals the value with AES-GCM. No Touch ID, no prompt: the
// secret is what macOS gives only to the helper's signature, and the helper
// answers only ocluso signed by the same team.

// sealFormat is the newest format of sealed values this ocluso opens.
const sealFormat = 1

// ErrSealDamaged: a sealed value doesn't open with this helper's secret.
var ErrSealDamaged = errors.New("its encrypted copy doesn't open: it was changed, belongs to another key, or was encrypted by ocluso on another Mac. Store the key again: ocluso rotate NAME")

// Sealer seals Standard keys through this ocluso's helper.
type Sealer struct {
	Others func() []string // the other copies of ocluso on this Mac: see Sealable
	// NotNow is a file that remembers for a while why values can't be sealed,
	// so that a copy that can't seal doesn't ask its helper at every command.
	NotNow string

	once sync.Once
	err  error
}

// notNowFor is how long a "can't seal" is believed without asking again.
const notNowFor = 10 * time.Minute

type notNow struct {
	Why   string    `json:"why"`
	Until time.Time `json:"until"`
	Key   string    `json:"key"`
}

// Sealable says why values can't be sealed now, asked once per command.
func (s *Sealer) Sealable() error {
	s.once.Do(func() {
		var others []string
		if s.Others != nil {
			others = s.Others()
		}
		me, _ := Helper()
		key := strings.Join(append([]string{me}, others...), "\x00") // a new place, or another copy: ask again
		if s.NotNow != "" && !testFresh() {
			var n notNow
			if b, err := os.ReadFile(s.NotNow); err == nil && json.Unmarshal(b, &n) == nil && n.Key == key && time.Now().Before(n.Until) {
				s.err = errors.New(n.Why)
				return
			}
		}
		s.err = Sealable(others)
		if s.NotNow != "" {
			if s.err == nil {
				os.Remove(s.NotNow)
			} else {
				b, _ := json.Marshal(notNow{s.err.Error(), time.Now().Add(notNowFor), key})
				_ = os.WriteFile(s.NotNow, b, 0o600)
			}
		}
	})
	return s.err
}

// Sealable says why Standard keys can't be sealed, or nil: the helper must be
// signed, and every other copy of ocluso on this Mac must be able to open them
// too, or a key added in the app would stop working in the terminal.
func Sealable(others []string) error {
	if _, err := Helper(); err != nil {
		return err
	}
	return agree(others, true)
}

func (s *Sealer) Seal(service, account, value string) (string, error) {
	r, err := call(request{Do: "seal", Service: service, Account: account, Value: []byte(value)}, 10*time.Second)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(r.Sealed, keyring.SealV1) {
		return "", errors.New("the Touch ID helper gave no encrypted copy")
	}
	return r.Sealed, nil
}

// Unseal opens a sealed value. A copy that can't, because it isn't signed or
// has no helper, says so before anything else.
func (s *Sealer) Unseal(service, account, sealed string) (string, error) {
	if !strings.HasPrefix(sealed, keyring.SealV1) {
		return "", errors.New("it was encrypted by a newer ocluso; update this one. The key is still there")
	}
	if _, err := Helper(); err != nil {
		return "", keyring.ErrSealedHere
	}
	r, err := call(request{Do: "unseal", Service: service, Account: account, Sealed: sealed}, 10*time.Second)
	switch {
	case errors.Is(err, ErrTied):
		return "", keyring.ErrSealedHere // the helper isn't signed
	case err != nil && strings.Contains(err.Error(), "bad request"):
		return "", keyring.ErrSealedHere // an older helper
	case errors.Is(err, ErrTieSecret):
		return "", errors.New("it is encrypted with the Touch ID helper's secret, which can't be read from your login keychain. If the item ocluso-touch-id-helper was deleted, store the key again: ocluso rotate " + account)
	case err != nil:
		return "", err
	}
	return string(r.Value), nil
}

// SealValue is the format the helper writes, for the stand-in helper and the
// tests: secret is the helper's own. Real values are only ever sealed by the
// helper, which never hands its secret out.
func SealValue(secret []byte, service, account, value string) (string, error) {
	g, err := itemCipher(secret, service, account)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	box := g.Seal(nonce, nonce, []byte(value), []byte(keyring.SealV1))
	return keyring.SealV1 + base64.StdEncoding.EncodeToString(box), nil
}

// UnsealValue opens what SealValue (or the helper) sealed for this item.
func UnsealValue(secret []byte, service, account, sealed string) (string, error) {
	rest, ok := strings.CutPrefix(sealed, keyring.SealV1)
	if !ok {
		return "", ErrSealDamaged
	}
	box, err := base64.StdEncoding.DecodeString(rest)
	g, gerr := itemCipher(secret, service, account)
	if err != nil || gerr != nil || len(box) < g.NonceSize()+g.Overhead() {
		return "", ErrSealDamaged
	}
	v, err := g.Open(nil, box[:g.NonceSize()], box[g.NonceSize():], []byte(keyring.SealV1))
	if err != nil {
		return "", ErrSealDamaged
	}
	return string(v), nil
}

// itemCipher is the AES-GCM of one item: a key of its own, so that a sealed
// value moved to another item doesn't open there.
func itemCipher(secret []byte, service, account string) (cipher.AEAD, error) {
	// The service's length first: "a" + "bc" is not "ab" + "c".
	k, err := hkdf.Key(sha256.New, secret, []byte("ocluso-enc-1"), strconv.Itoa(len(service))+":"+service+account, 32)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}
