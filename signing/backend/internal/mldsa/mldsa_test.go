package mldsa

import (
	"bytes"
	"crypto/rand"
	"testing"

	pb "mldsasigner/gen/signer/v1"
)

func TestAllParamsAllHashes(t *testing.T) {
	for _, p := range AllParams() {
		seed := make([]byte, SeedSize)
		_, _ = rand.Read(seed)
		pk, err := p.PublicKeyFromSeed(seed)
		if err != nil || len(pk) != p.PublicKeySize {
			t.Fatalf("%s: pk %v", p.Name, err)
		}
		ctx := []byte("ctx")
		msg := []byte("hello world")

		// pure
		sig, err := p.SignPure(seed, msg, ctx, true)
		if err != nil || !p.VerifyPure(pk, msg, ctx, sig) {
			t.Fatalf("%s pure failed", p.Name)
		}
		if p.VerifyPure(pk, []byte("other"), ctx, sig) || p.VerifyPure(pk, msg, []byte("x"), sig) {
			t.Fatalf("%s pure accepted wrong msg/ctx", p.Name)
		}

		for _, h := range AllHashes() {
			d := DigestBytes(h, msg)
			if len(d) != h.Size {
				t.Fatalf("%s digest size %d != %d", h.Name, len(d), h.Size)
			}
			sig, mp, err := p.SignHash(seed, ctx, h, d, true)
			if err != nil {
				t.Fatal(err)
			}
			if !p.VerifyHash(pk, ctx, h, d, sig) || !p.VerifyMPrime(pk, mp, sig) {
				t.Fatalf("%s/%s hash verify failed", p.Name, h.Name)
			}
			// domain separation: HashML-DSA sig must NOT verify as pure ML-DSA over the digest or message
			if p.VerifyPure(pk, d, ctx, sig) || p.VerifyPure(pk, msg, ctx, sig) {
				t.Fatalf("%s/%s hash sig verified as pure", p.Name, h.Name)
			}
			d2 := append([]byte(nil), d...)
			d2[0] ^= 1
			if p.VerifyHash(pk, ctx, h, d2, sig) {
				t.Fatal("accepted tampered digest")
			}
			// wrong hash alg with same-size digest must fail (OID is bound)
			for _, o := range AllHashes() {
				if o.ID != h.ID && o.Size == h.Size && p.VerifyHash(pk, ctx, o, d, sig) {
					t.Fatalf("OID not bound: %s accepted as %s", h.Name, o.Name)
				}
			}
		}
	}
}

func TestMPrimeLayout(t *testing.T) {
	h, _ := HashFor(pb.HashAlgorithm_SHA2_512)
	d := bytes.Repeat([]byte{0xAB}, 64)
	m, err := BuildMPrimeHash([]byte("hi"), h, d)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x01, 0x02, 'h', 'i', 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03}, d...)
	if !bytes.Equal(m, want) {
		t.Fatalf("M' mismatch\n got %x\nwant %x", m, want)
	}
}

func TestKnownHashVectors(t *testing.T) {
	// Well-known digests of "abc" (FIPS 180-4 / 202 examples)
	cases := map[pb.HashAlgorithm]string{
		pb.HashAlgorithm_SHA2_256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		pb.HashAlgorithm_SHA3_256: "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
		pb.HashAlgorithm_SHAKE128: "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
		pb.HashAlgorithm_SHAKE256: "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739" +
			"d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
	}
	for id, want := range cases {
		h, _ := HashFor(id)
		if got := hexs(DigestBytes(h, []byte("abc"))); got != want {
			t.Errorf("%s: got %s want %s", h.Name, got, want)
		}
	}
}

func hexs(b []byte) string {
	const d = "0123456789abcdef"
	o := make([]byte, 0, len(b)*2)
	for _, c := range b {
		o = append(o, d[c>>4], d[c&15])
	}
	return string(o)
}

func TestHashStrengthPolicy(t *testing.T) {
	p87, _ := ParamsFor(pb.ParameterSet_ML_DSA_87)
	p44, _ := ParamsFor(pb.ParameterSet_ML_DSA_44)
	s256, _ := HashFor(pb.HashAlgorithm_SHA2_256)
	s512, _ := HashFor(pb.HashAlgorithm_SHA2_512)
	if p87.CheckHashStrength(s256) == nil {
		t.Fatal("SHA-256 must be rejected for ML-DSA-87")
	}
	if p44.CheckHashStrength(s256) != nil || p87.CheckHashStrength(s512) != nil {
		t.Fatal("unexpected rejection")
	}
}
