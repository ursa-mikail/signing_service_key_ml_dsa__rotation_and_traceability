// Package mldsa wraps cloudflare/circl ML-DSA (FIPS 204) behind one small API:
// key derivation from a seed, pure ML-DSA, and HashML-DSA with a hash registry.
package mldsa

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	pb "mldsasigner/gen/signer/v1"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const SeedSize = 32

// Params describes one FIPS 204 parameter set plus the adapters to circl.
type Params struct {
	ID            pb.ParameterSet
	Name          string
	OID           asn1.ObjectIdentifier
	Lambda        int // collision-strength target in bits (128/192/256)
	PublicKeySize int
	SignatureSize int

	derivePK       func(seed []byte) []byte
	signPure       func(seed, msg, ctx []byte, randomized bool) ([]byte, error)
	signInternal   func(seed, mPrime []byte, randomized bool) ([]byte, error)
	verifyPure     func(pk, msg, ctx, sig []byte) bool
	verifyInternal func(pk, mPrime, sig []byte) bool
}

var paramSets = []*Params{
	{
		ID: pb.ParameterSet_ML_DSA_44, Name: "ML-DSA-44", OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		Lambda: 128, PublicKeySize: mldsa44.PublicKeySize, SignatureSize: mldsa44.SignatureSize,
		derivePK: func(seed []byte) []byte {
			var s [SeedSize]byte
			copy(s[:], seed)
			pk, _ := mldsa44.NewKeyFromSeed(&s)
			return pk.Bytes()
		},
		signPure: func(seed, msg, ctx []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa44.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa44.SignatureSize)
			return sig, mldsa44.SignTo(sk, msg, ctx, r, sig)
		},
		signInternal: func(seed, mp []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa44.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa44.SignatureSize)
			return sig, mldsa44.SignInternalTo(sk, mp, r, sig)
		},
		verifyPure: func(pk, msg, ctx, sig []byte) bool {
			var k mldsa44.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa44.Verify(&k, msg, ctx, sig)
		},
		verifyInternal: func(pk, mp, sig []byte) bool {
			var k mldsa44.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa44.VerifyInternal(&k, mp, sig)
		},
	},
	{
		ID: pb.ParameterSet_ML_DSA_65, Name: "ML-DSA-65", OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
		Lambda: 192, PublicKeySize: mldsa65.PublicKeySize, SignatureSize: mldsa65.SignatureSize,
		derivePK: func(seed []byte) []byte {
			var s [SeedSize]byte
			copy(s[:], seed)
			pk, _ := mldsa65.NewKeyFromSeed(&s)
			return pk.Bytes()
		},
		signPure: func(seed, msg, ctx []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa65.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa65.SignatureSize)
			return sig, mldsa65.SignTo(sk, msg, ctx, r, sig)
		},
		signInternal: func(seed, mp []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa65.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa65.SignatureSize)
			return sig, mldsa65.SignInternalTo(sk, mp, r, sig)
		},
		verifyPure: func(pk, msg, ctx, sig []byte) bool {
			var k mldsa65.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa65.Verify(&k, msg, ctx, sig)
		},
		verifyInternal: func(pk, mp, sig []byte) bool {
			var k mldsa65.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa65.VerifyInternal(&k, mp, sig)
		},
	},
	{
		ID: pb.ParameterSet_ML_DSA_87, Name: "ML-DSA-87", OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
		Lambda: 256, PublicKeySize: mldsa87.PublicKeySize, SignatureSize: mldsa87.SignatureSize,
		derivePK: func(seed []byte) []byte {
			var s [SeedSize]byte
			copy(s[:], seed)
			pk, _ := mldsa87.NewKeyFromSeed(&s)
			return pk.Bytes()
		},
		signPure: func(seed, msg, ctx []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa87.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa87.SignatureSize)
			return sig, mldsa87.SignTo(sk, msg, ctx, r, sig)
		},
		signInternal: func(seed, mp []byte, r bool) ([]byte, error) {
			var s [SeedSize]byte
			copy(s[:], seed)
			_, sk := mldsa87.NewKeyFromSeed(&s)
			sig := make([]byte, mldsa87.SignatureSize)
			return sig, mldsa87.SignInternalTo(sk, mp, r, sig)
		},
		verifyPure: func(pk, msg, ctx, sig []byte) bool {
			var k mldsa87.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa87.Verify(&k, msg, ctx, sig)
		},
		verifyInternal: func(pk, mp, sig []byte) bool {
			var k mldsa87.PublicKey
			if k.UnmarshalBinary(pk) != nil {
				return false
			}
			return mldsa87.VerifyInternal(&k, mp, sig)
		},
	},
}

// AllParams returns the supported parameter sets.
func AllParams() []*Params { return paramSets }

// ParamsFor looks up a parameter set.
func ParamsFor(id pb.ParameterSet) (*Params, error) {
	for _, p := range paramSets {
		if p.ID == id {
			return p, nil
		}
	}
	return nil, fmt.Errorf("unsupported parameter set %v", id)
}

// PublicKeyFromSeed derives the raw public key (FIPS 204 KeyGen_internal(ξ)).
func (p *Params) PublicKeyFromSeed(seed []byte) ([]byte, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", SeedSize)
	}
	return p.derivePK(seed), nil
}

// SPKIDER encodes the public key as SubjectPublicKeyInfo with the ML-DSA OID and
// absent parameters (the encoding used by RFC 9881 / OpenSSL 3.5+).
func (p *Params) SPKIDER(pk []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: p.OID},
		PublicKey: asn1.BitString{Bytes: pk, BitLength: len(pk) * 8},
	})
}

// SPKIPEM is SPKIDER wrapped in a "PUBLIC KEY" PEM block.
func (p *Params) SPKIPEM(pk []byte) (string, error) {
	der, err := p.SPKIDER(pk)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// ParseSPKIPEM is the inverse of SPKIPEM: returns the parameter set and raw public key.
func ParseSPKIPEM(s string) (*Params, []byte, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, nil, fmt.Errorf("no PEM block found")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(blk.Bytes, &spki); err != nil || len(rest) != 0 {
		return nil, nil, fmt.Errorf("not a SubjectPublicKeyInfo")
	}
	for _, p := range paramSets {
		if p.OID.Equal(spki.Algorithm.Algorithm) {
			if len(spki.PublicKey.Bytes) != p.PublicKeySize {
				return nil, nil, fmt.Errorf("%s public key must be %d bytes", p.Name, p.PublicKeySize)
			}
			return p, spki.PublicKey.Bytes, nil
		}
	}
	return nil, nil, fmt.Errorf("unsupported algorithm OID %s", spki.Algorithm.Algorithm)
}
