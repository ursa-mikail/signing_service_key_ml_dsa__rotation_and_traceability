package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"mldsasigner/internal/keywrap"
	"mldsasigner/internal/mldsa"
)

// KeyBackend is THE seam for moving private keys out of Postgres.
//
// The demo implementation (SeedBackend) keeps the 32-byte ML-DSA seed AES-GCM-wrapped in the
// `keys.enc_seed` column. For production implement this interface against an HSM / cloud KMS
// that supports ML-DSA (PKCS#11 v3.2 CKM_ML_DSA / CKM_HASH_ML_DSA, or a vendor API) so the seed
// never exists in this process or in Postgres. `handle` is whatever the backend persisted in
// enc_seed (for an HSM: a key label / URI).
type KeyBackend interface {
	Name() string
	// Create makes a new key; returns raw public key and an opaque handle to persist.
	Create(ctx context.Context, keyID string, p *mldsa.Params) (publicKey, handle []byte, err error)
	SignPure(ctx context.Context, keyID string, p *mldsa.Params, handle, msg, sctx []byte) ([]byte, error)
	SignHash(ctx context.Context, keyID string, p *mldsa.Params, handle, sctx []byte, h *mldsa.Hash, digest []byte) (sig, mPrime []byte, err error)
}

// ErrCannotUnwrap means the stored seed could not be decrypted with the current MASTER_KEY_HEX.
var ErrCannotUnwrap = errors.New("cannot unwrap the stored private key: MASTER_KEY_HEX differs from the one used when the key was created (restore the old .env, or run ./clean and start fresh)")

// SeedBackend — DEMO ONLY. Private seeds live (encrypted) in Postgres.
type SeedBackend struct {
	W          *keywrap.Wrapper
	Randomized bool // hedged signing (FIPS 204 default). false = deterministic variant.
}

func (b *SeedBackend) Name() string {
	return "postgres-wrapped-seed (DEMO — use an HSM in production)"
}

func aad(keyID string, p *mldsa.Params) []byte {
	return []byte("mldsa-signer/seed/v1|" + keyID + "|" + p.Name)
}

func (b *SeedBackend) Create(_ context.Context, keyID string, p *mldsa.Params) ([]byte, []byte, error) {
	seed := make([]byte, mldsa.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	defer zero(seed)
	pk, err := p.PublicKeyFromSeed(seed)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := b.W.Seal(seed, aad(keyID, p))
	return pk, sealed, err
}

func (b *SeedBackend) open(keyID string, p *mldsa.Params, handle []byte) ([]byte, error) {
	seed, err := b.W.Open(handle, aad(keyID, p))
	if err != nil {
		return nil, fmt.Errorf("%w: key %s", ErrCannotUnwrap, keyID)
	}
	return seed, nil
}

func (b *SeedBackend) SignPure(_ context.Context, keyID string, p *mldsa.Params, handle, msg, sctx []byte) ([]byte, error) {
	seed, err := b.open(keyID, p, handle)
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	return p.SignPure(seed, msg, sctx, b.Randomized)
}

func (b *SeedBackend) SignHash(_ context.Context, keyID string, p *mldsa.Params, handle, sctx []byte, h *mldsa.Hash, digest []byte) ([]byte, []byte, error) {
	seed, err := b.open(keyID, p, handle)
	if err != nil {
		return nil, nil, err
	}
	defer zero(seed)
	return p.SignHash(seed, sctx, h, digest, b.Randomized)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func fingerprint(pk []byte) string { s := sha256.Sum256(pk); return hex.EncodeToString(s[:]) }
