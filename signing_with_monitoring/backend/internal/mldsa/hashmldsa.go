package mldsa

import (
	"errors"
	"fmt"
	"io"

	pb "mldsasigner/gen/signer/v1"
)

var (
	ErrContextTooLong = errors.New("context must be at most 255 bytes")
	ErrWeakHash       = errors.New("hash collision strength is below the parameter set's lambda")
)

// CheckHashStrength implements the policy "PH collision strength >= lambda"
// (FIPS 204 §5.4 guidance: 128 / 192 / 256 for ML-DSA-44 / -65 / -87).
func (p *Params) CheckHashStrength(h *Hash) error {
	if h.CollisionBits < p.Lambda {
		return fmt.Errorf("%w: %s gives %d-bit collision strength, %s needs >= %d",
			ErrWeakHash, h.Name, h.CollisionBits, p.Name, p.Lambda)
	}
	return nil
}

// BuildMPrimeHash returns M' for HashML-DSA (FIPS 204 Algorithm 4, line 23):
//
//	M' = 0x01 || len(ctx) || ctx || DER(OID(PH)) || PH(M)
func BuildMPrimeHash(ctx []byte, h *Hash, digest []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	if len(digest) != h.Size {
		return nil, fmt.Errorf("digest for %s must be %d bytes, got %d", h.Name, h.Size, len(digest))
	}
	m := make([]byte, 0, 2+len(ctx)+len(h.OIDDER)+len(digest))
	m = append(m, 0x01, byte(len(ctx)))
	m = append(m, ctx...)
	m = append(m, h.OIDDER...)
	m = append(m, digest...)
	return m, nil
}

// DigestReader hashes r to EOF with h (streaming; constant memory).
func DigestReader(h *Hash, r io.Reader) ([]byte, int64, error) {
	hh := h.New()
	n, err := io.Copy(hh, r)
	if err != nil {
		return nil, n, err
	}
	return hh.Sum(nil), n, nil
}

// DigestBytes is DigestReader for in-memory data.
func DigestBytes(h *Hash, b []byte) []byte {
	hh := h.New()
	_, _ = hh.Write(b)
	return hh.Sum(nil)
}

// SignPure is FIPS 204 Algorithm 2 (ML-DSA.Sign) over the full message.
func (p *Params) SignPure(seed, msg, ctx []byte, randomized bool) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	return p.signPure(seed, msg, ctx, randomized)
}

// SignHash is FIPS 204 Algorithm 4 (HashML-DSA.Sign) given PH(M). Returns (sig, M').
func (p *Params) SignHash(seed, ctx []byte, h *Hash, digest []byte, randomized bool) (sig, mPrime []byte, err error) {
	mPrime, err = BuildMPrimeHash(ctx, h, digest)
	if err != nil {
		return nil, nil, err
	}
	sig, err = p.signInternal(seed, mPrime, randomized)
	return sig, mPrime, err
}

// VerifyPure is FIPS 204 Algorithm 3.
func (p *Params) VerifyPure(pk, msg, ctx, sig []byte) bool {
	if len(sig) != p.SignatureSize || len(pk) != p.PublicKeySize {
		return false
	}
	return p.verifyPure(pk, msg, ctx, sig)
}

// VerifyHash is FIPS 204 Algorithm 5 given PH(M).
func (p *Params) VerifyHash(pk, ctx []byte, h *Hash, digest, sig []byte) bool {
	if len(sig) != p.SignatureSize || len(pk) != p.PublicKeySize {
		return false
	}
	mp, err := BuildMPrimeHash(ctx, h, digest)
	if err != nil {
		return false
	}
	return p.verifyInternal(pk, mp, sig)
}

// VerifyMPrime verifies a signature over an already-built M' (offline bundles).
func (p *Params) VerifyMPrime(pk, mPrime, sig []byte) bool {
	if len(sig) != p.SignatureSize || len(pk) != p.PublicKeySize {
		return false
	}
	return p.verifyInternal(pk, mPrime, sig)
}

// ParamsByName finds a parameter set by its canonical name ("ML-DSA-65").
func ParamsByName(n string) (*Params, bool) {
	for _, p := range paramSets {
		if p.Name == n {
			return p, true
		}
	}
	return nil, false
}

// HashByName finds a hash by enum name ("SHA2_512").
func HashByName(n string) (*Hash, bool) {
	v, ok := pb.HashAlgorithm_value[n]
	if !ok {
		return nil, false
	}
	return HashFor(pb.HashAlgorithm(v))
}
