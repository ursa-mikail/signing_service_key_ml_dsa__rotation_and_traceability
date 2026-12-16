package mldsa87

// ---------------------------------------------------------------------------
// LOCAL PATCH (mldsa-signer): not part of upstream cloudflare/circl.
//
// Upstream circl exposes only "pure" ML-DSA (FIPS 204 Alg. 2/3), which fixes the
// message prefix byte to 0x00. HashML-DSA (FIPS 204 Alg. 4/5) uses prefix 0x01
// and signs M' = 0x01 || len(ctx) || ctx || OID || PH(M). To reach it we export
// the already-existing, already-tested Sign_internal / Verify_internal (Alg. 7/8).
// The caller (backend/internal/mldsa) builds M' and is responsible for it.
// ---------------------------------------------------------------------------

import (
	cryptoRand "crypto/rand"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87/internal"
)

// SignInternalTo is ML-DSA.Sign_internal (FIPS 204 Alg. 7) over a caller-built M'.
// sig must have length >= SignatureSize. If randomized is false the signature is
// deterministic (rnd = 0^32).
func SignInternalTo(sk *PrivateKey, mPrime []byte, randomized bool, sig []byte) error {
	var rnd [32]byte
	if randomized {
		if _, err := cryptoRand.Read(rnd[:]); err != nil {
			return err
		}
	}
	internal.SignTo(
		(*internal.PrivateKey)(sk),
		func(w io.Writer) { _, _ = w.Write(mPrime) },
		rnd,
		sig,
	)
	return nil
}

// VerifyInternal is ML-DSA.Verify_internal (FIPS 204 Alg. 8) over a caller-built M'.
func VerifyInternal(pk *PublicKey, mPrime, sig []byte) bool {
	return internal.Verify(
		(*internal.PublicKey)(pk),
		func(w io.Writer) { _, _ = w.Write(mPrime) },
		sig,
	)
}
