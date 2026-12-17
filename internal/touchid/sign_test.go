package touchid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func TestVerify(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := k.PublicKey.Bytes()
	data := []byte("ocluso-rules-1\nabc\n")
	h := sha256.Sum256(data)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	if !Verify(pub, data, sig) {
		t.Fatal("a good signature failed")
	}
	if Verify(pub, append(data, 'x'), sig) {
		t.Fatal("other data passed")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opub, _ := other.PublicKey.Bytes()
	if Verify(opub, data, sig) || Verify(pub[:64], data, sig) || Verify(nil, data, sig) || Verify(pub, data, nil) {
		t.Fatal("a wrong key or signature passed")
	}
}
