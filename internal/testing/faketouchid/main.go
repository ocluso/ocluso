// Command faketouchid stands in for the Secure Enclave helper in tests. Its
// keys live in $FAKE_TOUCHID_DIR ("this Mac"). The file "answer" there says
// what the person does: yes (default), cancelled, timeout, locked or away.
// Every prompt's text is added to "prompts". The file "tie" there names the
// helper's own secret: without it the helper is one that ties no keys. A tied
// blob starts with that name, and opens only while the file still holds it.
// The same name is the secret Standard keys are sealed with ("seal", "unseal");
// the file "noseal" there makes it a helper from before sealing.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/touchid"
)

func main() {
	dir := os.Getenv("FAKE_TOUCHID_DIR")
	var r struct {
		Do, Reason               string
		Blob, Eph, Data, Value   []byte
		Service, Account, Sealed string
		Items                    []struct{ Blob, Eph []byte }
		Ask                      *struct {
			Usual  float64
			Preset bool
		}
	}
	raw, _ := io.ReadAll(os.Stdin)
	json.Unmarshal(raw, &r)
	out := func(m map[string]any) { json.NewEncoder(os.Stdout).Encode(m); os.Exit(0) }
	b, _ := os.ReadFile(filepath.Join(dir, "answer"))
	say := strings.TrimSpace(string(b))
	person := map[string]string{"locked": "locked", "away": "away"}[say]
	tb, _ := os.ReadFile(filepath.Join(dir, "tie"))
	mark, tie := "ocluso-tied-1:", strings.TrimSpace(string(tb))
	_, err := os.Stat(filepath.Join(dir, "noseal"))
	seals := err != nil
	untie := func(b []byte) []byte {
		rest, ok := strings.CutPrefix(string(b), mark)
		if !ok {
			return b
		}
		if tie == "" {
			out(map[string]any{"error": "tied"})
		}
		if rest, ok = strings.CutPrefix(rest, tie+":"); !ok {
			out(map[string]any{"error": "tie-secret", "detail": "damaged"})
		}
		return []byte(rest)
	}
	r.Blob = untie(r.Blob)
	for i := range r.Items {
		r.Items[i].Blob = untie(r.Items[i].Blob)
	}
	switch r.Do {
	case "status":
		m := map[string]any{"enclave": say != "no-enclave", "person": person, "tie": tie}
		if tie != "" && seals {
			m["seal"] = 1
		}
		out(m)
	case "seal", "unseal":
		if !seals {
			out(map[string]any{"error": "bad request"})
		}
		if tie == "" {
			out(map[string]any{"error": "tied"})
		}
		if r.Service == "" || r.Account == "" {
			out(map[string]any{"error": "bad request"})
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "unseals")); r.Do == "unseal" { // counts the helper's work
			os.WriteFile(filepath.Join(dir, "unseals"), append(b, '.'), 0o600)
		}
		if r.Do == "seal" {
			s, err := touchid.SealValue([]byte(tie), r.Service, r.Account, string(r.Value))
			if err != nil {
				out(map[string]any{"error": "failed"})
			}
			out(map[string]any{"sealed": s})
		}
		v, err := touchid.UnsealValue([]byte(tie), r.Service, r.Account, r.Sealed)
		if err != nil {
			out(map[string]any{"error": "sealed-damaged"})
		}
		out(map[string]any{"value": []byte(v)})
	case "tie":
		if tie == "" {
			out(map[string]any{"error": "tied"})
		}
		out(map[string]any{"blob": append([]byte(mark+tie+":"), r.Blob...)})
	case "mac": // with the secret named in "tie"; without one, it is an unsigned helper
		if tie == "" {
			out(map[string]any{"error": "tied"})
		}
		k := sha256.Sum256([]byte("fake-tie:" + tie))
		m := hmac.New(sha256.New, k[:])
		m.Write(r.Data)
		out(map[string]any{"mac": m.Sum(nil)})
	case "new":
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		id := make([]byte, 140)
		rand.Read(id)
		os.WriteFile(filepath.Join(dir, hex.EncodeToString(id[:8])), k.Bytes(), 0o600)
		out(map[string]any{"blob": id, "pub": k.PublicKey().Bytes()})
	case "open", "confirm":
		if person != "" {
			out(map[string]any{"error": "nobody", "detail": person})
		}
		items := r.Items
		if r.Do == "open" && items == nil {
			items = append(items, struct{ Blob, Eph []byte }{r.Blob, r.Eph})
		}
		var raws [][]byte
		for _, it := range items {
			raw, err := os.ReadFile(filepath.Join(dir, hex.EncodeToString(it.Blob[:8])))
			if err != nil {
				out(map[string]any{"error": "other-mac"})
			}
			raws = append(raws, raw)
		}
		f, _ := os.OpenFile(filepath.Join(dir, "prompts"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, strings.ReplaceAll(r.Reason, "\n", " ")) // one prompt per line
		f.Close()
		if say == "cancelled" || say == "timeout" {
			out(map[string]any{"error": say})
		}
		// The file "for" chooses how long: "long", "once" or seconds. Without it, what the window has chosen already.
		lasts := 0.0
		if q := r.Ask; q != nil {
			os.WriteFile(filepath.Join(dir, "ask"), raw, 0o600)
			b, _ := os.ReadFile(filepath.Join(dir, "for"))
			if c := strings.TrimSpace(string(b)); c == "long" || c == "" && q.Preset {
				lasts = q.Usual
			} else if n, err := strconv.ParseFloat(c, 64); err == nil {
				lasts = n
			}
		}
		if r.Do == "confirm" {
			out(map[string]any{"ok": true, "for": lasts})
		}
		var keys [][]byte
		for i, raw := range raws {
			k, _ := ecdh.P256().NewPrivateKey(raw)
			e, _ := ecdh.P256().NewPublicKey(items[i].Eph)
			s, _ := k.ECDH(e)
			key, _ := hkdf.Key(sha256.New, s, items[i].Eph, "ocluso-touch-id-1", 32)
			if say == "wrong" {
				key[0] ^= 1
			}
			keys = append(keys, key)
		}
		if r.Items == nil {
			out(map[string]any{"secret": keys[0], "for": lasts})
		}
		out(map[string]any{"secrets": keys, "for": lasts})
	case "new-signing":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		id := make([]byte, 140)
		rand.Read(id)
		der, _ := x509.MarshalECPrivateKey(k)
		os.WriteFile(filepath.Join(dir, hex.EncodeToString(id[:8])), der, 0o600)
		pub, _ := k.PublicKey.Bytes()
		out(map[string]any{"blob": id, "pub": pub})
	case "sign":
		if person != "" {
			out(map[string]any{"error": "nobody", "detail": person})
		}
		if len(r.Blob) < 8 {
			out(map[string]any{"error": "bad request"})
		}
		der, err := os.ReadFile(filepath.Join(dir, hex.EncodeToString(r.Blob[:8])))
		if err != nil {
			out(map[string]any{"error": "other-mac"})
		}
		f, _ := os.OpenFile(filepath.Join(dir, "prompts"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, strings.ReplaceAll(r.Reason, "\n", " "))
		f.Close()
		if say == "cancelled" || say == "timeout" {
			out(map[string]any{"error": say})
		}
		k, _ := x509.ParseECPrivateKey(der)
		h := sha256.Sum256(r.Data)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		out(map[string]any{"signature": sig})
	case "watch": // the file "screen" holding "locked" locks it
		if b, _ := os.ReadFile(filepath.Join(dir, "screen")); strings.TrimSpace(string(b)) == "locked" {
			out(map[string]any{"event": "locked"})
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"event": "watching"})
		for {
			if b, _ := os.ReadFile(filepath.Join(dir, "screen")); strings.TrimSpace(string(b)) == "locked" {
				out(map[string]any{"event": "locked"})
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}
