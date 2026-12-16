package mldsa

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"hash"

	pb "mldsasigner/gen/signer/v1"

	"golang.org/x/crypto/sha3"
)

// Hash describes one approved HashML-DSA pre-hash function (FIPS 204 Alg. 4,
// OIDs from NIST CSOR "hashAlgs" arc 2.16.840.1.101.3.4.2.*).
type Hash struct {
	ID            pb.HashAlgorithm
	Name          string
	OID           asn1.ObjectIdentifier
	OIDDER        []byte // DER TLV of the OID, exactly as it appears inside M'
	Size          int    // digest bytes PH(M)
	CollisionBits int
	New           func() hash.Hash
}

type shake struct {
	h      sha3.ShakeHash
	outLen int
}

func (s *shake) Write(p []byte) (int, error) { return s.h.Write(p) }
func (s *shake) Sum(b []byte) []byte {
	c := s.h.Clone()
	out := make([]byte, s.outLen)
	_, _ = c.Read(out)
	return append(b, out...)
}
func (s *shake) Reset()         { s.h.Reset() }
func (s *shake) Size() int      { return s.outLen }
func (s *shake) BlockSize() int { return s.h.BlockSize() }

func mk(id pb.HashAlgorithm, name string, arc uint8, size, coll int, f func() hash.Hash) *Hash {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, int(arc)}
	der, _ := asn1.Marshal(oid)
	return &Hash{ID: id, Name: name, OID: oid, OIDDER: der, Size: size, CollisionBits: coll, New: f}
}

var hashes = []*Hash{
	mk(pb.HashAlgorithm_SHA2_256, "SHA-256", 1, 32, 128, sha256.New),
	mk(pb.HashAlgorithm_SHA2_384, "SHA-384", 2, 48, 192, sha512.New384),
	mk(pb.HashAlgorithm_SHA2_512, "SHA-512", 3, 64, 256, sha512.New),
	mk(pb.HashAlgorithm_SHA2_512_256, "SHA-512/256", 6, 32, 128, sha512.New512_256),
	mk(pb.HashAlgorithm_SHA3_256, "SHA3-256", 8, 32, 128, func() hash.Hash { return sha3.New256() }),
	mk(pb.HashAlgorithm_SHA3_384, "SHA3-384", 9, 48, 192, func() hash.Hash { return sha3.New384() }),
	mk(pb.HashAlgorithm_SHA3_512, "SHA3-512", 10, 64, 256, func() hash.Hash { return sha3.New512() }),
	// HashML-DSA uses SHAKE128 with 256-bit output and SHAKE256 with 512-bit output.
	mk(pb.HashAlgorithm_SHAKE128, "SHAKE128 (256-bit out)", 11, 32, 128, func() hash.Hash { return &shake{sha3.NewShake128(), 32} }),
	mk(pb.HashAlgorithm_SHAKE256, "SHAKE256 (512-bit out)", 12, 64, 256, func() hash.Hash { return &shake{sha3.NewShake256(), 64} }),
}

// AllHashes returns the registry in UI order.
func AllHashes() []*Hash { return hashes }

// HashFor looks a hash up by enum.
func HashFor(id pb.HashAlgorithm) (*Hash, bool) {
	for _, h := range hashes {
		if h.ID == id {
			return h, true
		}
	}
	return nil, false
}
