package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SeedDemo creates one key and four signatures covering the main target types and both modes,
// so the UI has something to explore. Disabled unless DEMO_MODE=true.
func (s *Service) SeedDemo(ctx context.Context, _ *pb.SeedDemoRequest) (*pb.SeedDemoResponse, error) {
	if !s.cfg.DemoMode {
		return nil, status.Error(codes.FailedPrecondition, "demo mode is disabled (set DEMO_MODE=true)")
	}
	ck, err := s.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "demo key"})
	if err != nil {
		return nil, err
	}
	kid := ck.Key.KeyId
	if ck.Key.State != pb.KeyState_KEY_STATE_ACTIVE { // a primary already existed: promote the demo key with a 1h overlap
		if _, err := s.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: kid, OverlapSeconds: 3600, Reason: "DEMO"}); err != nil {
			return nil, err
		}
	}
	out := &pb.SeedDemoResponse{Key: ck.Key}
	add := func(r *pb.SignRequest) error {
		r.KeyId = kid
		resp, err := s.Sign(ctx, r)
		if err != nil {
			return err
		}
		out.Signatures = append(out.Signatures, resp.Record)
		return nil
	}

	stmt, _ := json.Marshal(map[string]string{"type": "service-release", "service": "payments-api", "environment": "prod", "version": "2026.12.1"})
	if err := add(&pb.SignRequest{Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_SERVICE, Name: "payments-api 2026.12.1 release approval", Service: "payments-api@prod",
		Labels: map[string]string{"env": "prod"}}, Mode: pb.SigningMode_SIGNING_MODE_PURE, Input: &pb.SignRequest_Message{Message: stmt},
		Context: []byte("release-approval"), Reason: "DEMO: change ticket CHG-1042", RequestId: "demo-1"}); err != nil {
		return nil, err
	}

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "demo.internal.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &ek.PublicKey, ek)
	if err := add(&pb.SignRequest{Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_CERTIFICATE, Name: "demo.internal.example (self-signed)"},
		Mode: pb.SigningMode_SIGNING_MODE_PURE, Input: &pb.SignRequest_Message{Message: der}, Reason: "DEMO: attest certificate", RequestId: "demo-2"}); err != nil {
		return nil, err
	}

	blob := make([]byte, 2<<20) // pretend this is a 2 MiB firmware image
	_, _ = rand.Read(blob)
	sh, _ := mldsa.HashFor(pb.HashAlgorithm_SHA2_512)
	dg := mldsa.DigestBytes(sh, blob)
	if err := add(&pb.SignRequest{Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_IMAGE, Name: "firmware-2026.12.img", Uri: "s3://releases/firmware-2026.12.img", Service: "edge-gateway"},
		Mode: pb.SigningMode_SIGNING_MODE_HASH_ML_DSA, Input: &pb.SignRequest_Digest{Digest: &pb.Digest{Algorithm: pb.HashAlgorithm_SHA2_512, Value: dg, SourceSizeBytes: uint64(len(blob))}},
		Reason: "DEMO: client hashed, server never saw the bytes", RequestId: "demo-3"}); err != nil {
		return nil, err
	}

	pk2 := ck.Key.PublicKey
	if err := add(&pb.SignRequest{Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_PUBLIC_KEY, Name: "endorse: demo key's own public key"},
		Mode: pb.SigningMode_SIGNING_MODE_HASH_ML_DSA, HashAlgorithm: pb.HashAlgorithm_SHA3_512, Input: &pb.SignRequest_Message{Message: pk2},
		Reason: "DEMO: server-side SHA3-512 + HashML-DSA", RequestId: "demo-4"}); err != nil {
		return nil, err
	}
	return out, nil
}
