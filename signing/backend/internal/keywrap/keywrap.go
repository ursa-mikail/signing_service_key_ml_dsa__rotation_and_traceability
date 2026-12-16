// Package keywrap seals ML-DSA seeds at rest with AES-256-GCM.
//
// DEV-GRADE KEK HANDLING: the 32-byte key-encryption key comes from MASTER_KEY_HEX or a
// file on a Docker volume. In production, replace Wrapper with a KMS/HSM-backed one
// (the interface is two methods).
package keywrap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Wrapper struct{ aead cipher.AEAD }

func New(kek []byte) (*Wrapper, error) {
	if len(kek) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	b, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Wrapper{g}, nil
}

// LoadOrCreate returns a Wrapper from hexKey, else from file (creating it if absent).
func LoadOrCreate(hexKey, file string) (*Wrapper, string, error) {
	if hexKey != "" {
		k, err := hex.DecodeString(strings.TrimSpace(hexKey))
		if err != nil {
			return nil, "", fmt.Errorf("MASTER_KEY_HEX: %w", err)
		}
		w, err := New(k)
		return w, "env MASTER_KEY_HEX", err
	}
	if b, err := os.ReadFile(file); err == nil {
		k, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", file, err)
		}
		w, err := New(k)
		return w, "file " + file, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(file, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, "", err
	}
	w, err := New(k)
	return w, "NEW file " + file + " (dev-grade; use a KMS in production)", err
}

// Seal encrypts plaintext; aad binds it to its key row (key id + parameter set).
func (w *Wrapper) Seal(plaintext, aad []byte) ([]byte, error) {
	n := make([]byte, w.aead.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return w.aead.Seal(n, n, plaintext, aad), nil
}

func (w *Wrapper) Open(sealed, aad []byte) ([]byte, error) {
	ns := w.aead.NonceSize()
	if len(sealed) < ns+w.aead.Overhead() {
		return nil, errors.New("sealed blob too short")
	}
	return w.aead.Open(nil, sealed[:ns], sealed[ns:], aad)
}
