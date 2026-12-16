# Local patch to cloudflare/circl v1.6.1

Upstream: https://github.com/cloudflare/circl (BSD-3-Clause, see LICENSE)

This directory is a **trimmed** copy of circl v1.6.1 containing only what
`sign/mldsa/{mldsa44,mldsa65,mldsa87}` need to compile
(`internal/sha3`, `simd/keccakf1600`, `sign`, `sign/internal`). All upstream files are unmodified.

## The one addition

`sign/mldsa/mldsa{44,65,87}/zz_internal_export.go` — a new file per package that exports:

    SignInternalTo(sk, mPrime, randomized, sig) error   // FIPS 204 Alg. 7  ML-DSA.Sign_internal
    VerifyInternal(pk, mPrime, sig) bool                // FIPS 204 Alg. 8  ML-DSA.Verify_internal

These are the same functions circl already uses internally (and tests against NIST ACVP vectors);
they were merely unexported. Upstream's public `SignTo`/`Verify` always prefix the message with
`0x00 || len(ctx) || ctx` (pure ML-DSA). HashML-DSA needs prefix `0x01` and a different M', which
this service builds in `backend/internal/mldsa/hashmldsa.go`.

Why not use upstream untouched? Because upstream circl (v1.6.1) has no HashML-DSA API.
If a later circl release adds one, delete the `replace` line in `backend/go.mod` and switch over.
