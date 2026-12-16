package keywrap

import (
	"bytes"
	"testing"
)

func TestSealOpenBindsAAD(t *testing.T) {
	w, _ := New(bytes.Repeat([]byte{7}, 32))
	c, _ := w.Seal([]byte("seed"), []byte("key_a"))
	if p, err := w.Open(c, []byte("key_a")); err != nil || string(p) != "seed" {
		t.Fatal("roundtrip failed")
	}
	if _, err := w.Open(c, []byte("key_b")); err == nil {
		t.Fatal("ciphertext must be bound to its key id (AAD)")
	}
	c[len(c)-1] ^= 1
	if _, err := w.Open(c, []byte("key_a")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}
