package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"
	"mldsasigner/internal/trust"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const trustRootID = "trust-root"

// EnsureTrustRoot creates the key that signs the trust document (once).
// It is deliberately NOT one of the signing keys listed in that document.
func (s *Service) EnsureTrustRoot(ctx context.Context) error {
	if _, err := s.st.GetTrustRoot(ctx); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	p, _ := mldsa.ParamsFor(pb.ParameterSet_ML_DSA_65)
	pk, handle, err := s.kb.Create(ctx, trustRootID, p)
	if err != nil {
		return err
	}
	fp := fingerprint(pk)
	log.Printf("trust root created, fingerprint %s", fp)
	return s.st.InsertTrustRoot(ctx, &store.TrustRoot{ParameterSet: p.ID, PublicKey: pk, Fingerprint: fp, EncSeed: handle},
		store.AuditInput{Actor: "system", Action: "TRUST_ROOT_CREATED", SubjectType: "trust", SubjectID: trustRootID, Details: map[string]any{"fingerprint_sha256": fp, "algorithm": p.Name}})
}

func stateStr(st pb.KeyState) string {
	return map[pb.KeyState]string{pb.KeyState_KEY_STATE_PENDING: "pending", pb.KeyState_KEY_STATE_ACTIVE: "active", pb.KeyState_KEY_STATE_RETIRING: "retiring",
		pb.KeyState_KEY_STATE_RETIRED: "retired", pb.KeyState_KEY_STATE_REVOKED: "revoked"}[st]
}

func tp(t interface{ AsTime() time.Time }, ok bool) *time.Time {
	if !ok {
		return nil
	}
	x := t.AsTime().UTC()
	return &x
}

// GetTrustBundle returns the signed trust document: every key ever published, its state and windows,
// the current primary, and the policy verifiers should enforce. See README "Key rotation & continuity".
// buildBundle assembles the (unsigned) trust document from the current database state.
func (s *Service) buildBundle(ctx context.Context) (*trust.Bundle, []*store.KeyRow, string, error) {
	rows, err := s.st.ListKeys(ctx)
	if err != nil {
		return nil, nil, "", internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	ver, updated, err := s.st.TrustState(ctx)
	if err != nil {
		return nil, nil, "", internalErr(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	lambda := 128
	b := trust.Bundle{Schema: trust.Schema, TrustVersion: ver, Environment: s.cfg.Environment, UpdatedAt: updated.UTC().Truncate(time.Second),
		ExpiresAt: now.Add(s.cfg.TrustTTL), PrimaryKeyID: prim, Keys: []trust.Key{}}
	for _, r := range rows {
		k := s.view(r, prim)
		p, _ := mldsa.ParamsFor(k.ParameterSet)
		if k.KeyId == prim {
			lambda = p.Lambda
		}
		tk := trust.Key{KeyID: k.KeyId, Algorithm: p.Name, AlgorithmOID: p.OID.String(), PublicKeyB64URL: base64.RawURLEncoding.EncodeToString(k.PublicKey),
			FingerprintSHA256: k.FingerprintSha256, State: stateStr(k.State), SigningEnabled: k.SigningEnabled,
			SigningNotBefore: tp(k.SigningNotBefore, k.SigningNotBefore != nil), SigningNotAfter: tp(k.SigningNotAfter, k.SigningNotAfter != nil),
			Supersedes: k.Supersedes, SupersededBy: k.SupersededBy}
		switch k.State {
		case pb.KeyState_KEY_STATE_PENDING:
			tk.Comment = "Pre-published so verifiers hold it before cutover. Not signing yet."
		case pb.KeyState_KEY_STATE_ACTIVE:
			tk.Comment = "Primary. Callers that omit key_id sign with this key."
		case pb.KeyState_KEY_STATE_RETIRING:
			tk.Comment = "Overlap: still signing until signing_not_after, then verify-only."
		case pb.KeyState_KEY_STATE_RETIRED:
			tk.Comment = "Verify-only. Keep trusting signatures made inside the signing window."
		case pb.KeyState_KEY_STATE_REVOKED:
			tk.RevokedAt, tk.CompromiseWindowBeg, tk.RevocationReason = tp(k.RevokedAt, k.RevokedAt != nil), tp(k.CompromiseWindowStart, k.CompromiseWindowStart != nil), k.RevokeReason
			tk.Comment = "Distrusted. Signatures before compromise_window_start (if set) remain valid."
		}
		b.Keys = append(b.Keys, tk)
	}
	if prim == "" && len(rows) > 0 {
		if p, err := mldsa.ParamsFor(rows[0].Info.ParameterSet); err == nil {
			lambda = p.Lambda
		}
	}
	b.Defaults = trust.Defaults{Mode: "HASH_ML_DSA", Context: s.cfg.TrustContext}
	for _, h := range mldsa.AllHashes() {
		if h.CollisionBits >= lambda {
			b.Defaults.AllowedPrehash = append(b.Defaults.AllowedPrehash, h.ID.String())
		}
	}
	b.Defaults.Prehash = "SHA2_512"

	return &b, rows, prim, nil
}

func (s *Service) GetTrustBundle(ctx context.Context, _ *pb.GetTrustBundleRequest) (*pb.GetTrustBundleResponse, error) {
	c := callerOf(ctx)
	bp, rows, prim, err := s.buildBundle(ctx)
	if err != nil {
		return nil, err
	}
	b, ver := *bp, bp.TrustVersion
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, internalErr(err)
	}
	raw = append(raw, '\n')

	root, err := s.st.GetTrustRoot(ctx)
	if err != nil {
		return nil, internalErr(fmt.Errorf("trust root missing: %w", err))
	}
	p, _ := mldsa.ParamsFor(root.ParameterSet)
	sig, err := s.kb.SignPure(ctx, trustRootID, p, root.EncSeed, raw, []byte(trust.Context))
	if err != nil {
		return nil, backendErr(err)
	}
	pemStr, _ := p.SPKIPEM(root.PublicKey)
	sum := sha256.Sum256(raw)
	_ = s.st.Audit(ctx, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "TRUST_BUNDLE_FETCHED", SubjectType: "trust", SubjectID: s.cfg.TrustFileName,
		Details: map[string]any{"trust_version": ver, "primary_key_id": prim, "sha256": hex.EncodeToString(sum[:]), "keys": len(rows)}})
	if name := consumerOf(ctx); name != "" {
		if err := s.st.TouchConsumer(ctx, name, ver); err != nil {
			log.Printf("touch consumer %q: %v", name, err)
		}
	}
	if ver == 0 {
		return nil, status.Error(codes.Internal, "bad trust version")
	}
	return &pb.GetTrustBundleResponse{FileName: s.cfg.TrustFileName, BundleJson: string(raw), Signature: sig, RootPublicKeyPem: pemStr,
		RootFingerprintSha256: root.Fingerprint, TrustVersion: ver}, nil
}
