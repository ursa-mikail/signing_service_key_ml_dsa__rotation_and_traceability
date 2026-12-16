// Package service implements SignerService and AdminService (gRPC) — and is also what the
// REST gateway calls, so there is exactly one code path for every operation.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/metrics"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Config struct {
	MaxMessageBytes     int64
	EnforceHashStrength bool
	DemoMode            bool
	Version             string
	Environment         string        // e.g. "non-production"; appears in the trust document
	TrustFileName       string        // e.g. "signing-np.json"
	TrustContext        string        // advisory FIPS 204 context verifiers should require
	TrustTTL            time.Duration // how long a fetched trust document stays valid (fail-closed after)
	MinAutoRotationSecs int64         // smallest allowed automatic-rotation interval (demo: 1; production: use days)
	MinPublishLead      time.Duration // a key must have been PENDING this long before it may become primary (0 = no wait)
}

type Service struct {
	pb.UnimplementedSignerServiceServer
	pb.UnimplementedAdminServiceServer
	st  *store.Store
	kb  KeyBackend
	cfg Config
}

func New(st *store.Store, kb KeyBackend, cfg Config) *Service {
	return &Service{st: st, kb: kb, cfg: cfg}
}

// ---- caller identity (who/where) --------------------------------------------------------

type callerKey struct{}
type Caller struct{ Actor, Addr string }

func WithCaller(ctx context.Context, actor, addr string) context.Context {
	actor = strings.TrimSpace(actor)
	if actor == "" || !utf8.ValidString(actor) {
		actor = "anonymous"
	}
	if len(actor) > 120 {
		actor = actor[:120]
	}
	return context.WithValue(ctx, callerKey{}, Caller{actor, addr})
}
func callerOf(ctx context.Context) Caller {
	if c, ok := ctx.Value(callerKey{}).(Caller); ok {
		return c
	}
	return Caller{"anonymous", ""}
}

func rid(prefix string, nbytes int) string {
	b := make([]byte, nbytes)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func internalErr(err error) error {
	log.Printf("internal error: %v", err)
	return status.Error(codes.Internal, "internal error (see server log)")
}

func backendErr(err error) error {
	if errors.Is(err, ErrCannotUnwrap) {
		metrics.UnwrapFailures.WithLabelValues().Inc()
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return internalErr(err)
}

// ---- helpers ----------------------------------------------------------------------------

// effective derives the state callers should see: a RETIRING key whose overlap window ended is RETIRED.
func effective(k *pb.KeyInfo, now time.Time) pb.KeyState {
	if k.State == pb.KeyState_KEY_STATE_RETIRING && k.SigningNotAfter != nil && !now.Before(k.SigningNotAfter.AsTime()) {
		return pb.KeyState_KEY_STATE_RETIRED
	}
	return k.State
}

// view fills in derived/presentational fields. primary is the current primary key id.
func (s *Service) view(r *store.KeyRow, primary string) *pb.KeyInfo {
	k := r.Info
	k.State = effective(k, time.Now())
	k.IsPrimary = k.KeyId == primary && primary != ""
	k.SigningEnabled = k.State == pb.KeyState_KEY_STATE_ACTIVE || k.State == pb.KeyState_KEY_STATE_RETIRING
	if p, err := mldsa.ParamsFor(k.ParameterSet); err == nil {
		k.AlgorithmOid = p.OID.String()
		if len(k.PublicKey) > 0 {
			k.PublicKeyPem, _ = p.SPKIPEM(k.PublicKey)
		}
	}
	return k
}

func (s *Service) loadKey(ctx context.Context, id string) (*store.KeyRow, *mldsa.Params, error) {
	row, err := s.st.GetKey(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, status.Errorf(codes.NotFound, "key %q not found", id)
	} else if err != nil {
		return nil, nil, internalErr(err)
	}
	p, err := mldsa.ParamsFor(row.Info.ParameterSet)
	if err != nil {
		return nil, nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	s.view(row, prim)
	return row, p, nil
}

var keyIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,62}$`)

// ---- AdminService: config / keys ---------------------------------------------------------

func (s *Service) GetConfig(context.Context, *pb.GetConfigRequest) (*pb.GetConfigResponse, error) {
	r := &pb.GetConfigResponse{MaxMessageBytes: uint64(s.cfg.MaxMessageBytes), EnforceHashStrength: s.cfg.EnforceHashStrength,
		DemoMode: s.cfg.DemoMode, Version: s.cfg.Version, KeyBackend: s.kb.Name(), Environment: s.cfg.Environment, TrustFileName: s.cfg.TrustFileName, MinPublishLeadSeconds: int64(s.cfg.MinPublishLead.Seconds())}
	for _, h := range mldsa.AllHashes() {
		r.Hashes = append(r.Hashes, &pb.HashInfo{Algorithm: h.ID, Name: h.Name, Oid: h.OID.String(), DigestBytes: uint32(h.Size), CollisionBits: uint32(h.CollisionBits)})
	}
	for _, p := range mldsa.AllParams() {
		r.ParameterSets = append(r.ParameterSets, &pb.ParamInfo{ParameterSet: p.ID, Name: p.Name, Oid: p.OID.String(), Lambda: uint32(p.Lambda),
			PublicKeyBytes: uint32(p.PublicKeySize), SignatureBytes: uint32(p.SignatureSize)})
	}
	return r, nil
}

func (s *Service) CreateKey(ctx context.Context, r *pb.CreateKeyRequest) (*pb.CreateKeyResponse, error) {
	c := callerOf(ctx)
	if r.ParameterSet == pb.ParameterSet_PARAMETER_SET_UNSPECIFIED {
		r.ParameterSet = pb.ParameterSet_ML_DSA_65
	}
	p, err := mldsa.ParamsFor(r.ParameterSet)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(r.Label) > 120 {
		return nil, status.Error(codes.InvalidArgument, "label too long (max 120)")
	}
	id := r.KeyId
	if id == "" {
		id = rid("key_", 6)
	} else if !keyIDRe.MatchString(id) || id == "trust-root" {
		return nil, bad("key_id must match %s (lowercase letters, digits, . _ -; 3–63 chars), e.g. proj-myteam-non-production-2026-02", keyIDRe)
	}
	if _, err := s.st.GetKey(ctx, id); err == nil {
		return nil, status.Errorf(codes.AlreadyExists, "key %q already exists (key ids are never reused)", id)
	}
	pk, handle, err := s.kb.Create(ctx, id, p)
	if err != nil {
		return nil, internalErr(err)
	}
	info := &pb.KeyInfo{KeyId: id, Label: r.Label, ParameterSet: p.ID, PublicKey: pk, FingerprintSha256: fingerprint(pk),
		CreatedAt: timestamppb.Now(), CreatedBy: c.Actor}
	err = s.st.InsertKey(ctx, info, handle, r.Pending, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "KEY_CREATED", SubjectType: "key", SubjectID: id,
		Details: map[string]any{"parameter_set": p.Name, "label": r.Label, "fingerprint_sha256": info.FingerprintSha256, "backend": s.kb.Name()}})
	if err != nil {
		return nil, internalErr(err)
	}
	prim := ""
	if info.State == pb.KeyState_KEY_STATE_ACTIVE {
		prim = id
	}
	return &pb.CreateKeyResponse{Key: s.view(&store.KeyRow{Info: info}, prim)}, nil
}

func (s *Service) ListKeys(ctx context.Context, r *pb.ListKeysRequest) (*pb.ListKeysResponse, error) {
	rows, err := s.st.ListKeysRecent(ctx, int(r.GetLimit()), r.GetLight())
	if err != nil {
		return nil, internalErr(err)
	}
	counts, total, err := s.st.StateCounts(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	out := &pb.ListKeysResponse{Total: total, CountsByState: counts}
	for _, row := range rows { // already newest first
		out.Keys = append(out.Keys, s.view(row, prim))
	}
	return out, nil
}

func (s *Service) SetKeyState(ctx context.Context, r *pb.SetKeyStateRequest) (*pb.SetKeyStateResponse, error) {
	c := callerOf(ctx)
	if r.State != pb.KeyState_KEY_STATE_RETIRED && r.State != pb.KeyState_KEY_STATE_REVOKED {
		return nil, status.Error(codes.InvalidArgument, "state must be KEY_STATE_RETIRED or KEY_STATE_REVOKED")
	}
	if r.State == pb.KeyState_KEY_STATE_REVOKED && strings.TrimSpace(r.Reason) == "" {
		return nil, status.Error(codes.InvalidArgument, "a reason is required to revoke a key")
	}
	var cw *time.Time
	if r.CompromiseWindowStart != nil {
		if r.State != pb.KeyState_KEY_STATE_REVOKED {
			return nil, bad("compromise_window_start only applies to revocation")
		}
		t := r.CompromiseWindowStart.AsTime().UTC()
		cw = &t
	}
	action := map[pb.KeyState]string{pb.KeyState_KEY_STATE_RETIRED: "KEY_RETIRED", pb.KeyState_KEY_STATE_REVOKED: "KEY_REVOKED"}[r.State]
	det := map[string]any{"reason": r.Reason}
	if cw != nil {
		det["compromise_window_start"] = cw.Format(time.RFC3339)
	}
	err := s.st.SetKeyState(ctx, r.KeyId, r.State, r.Reason, cw, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: action, SubjectType: "key", SubjectID: r.KeyId, Details: det})
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Errorf(codes.NotFound, "key %q not found", r.KeyId)
	} else if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	row, _, err := s.loadKey(ctx, r.KeyId)
	if err != nil {
		return nil, err
	}
	return &pb.SetKeyStateResponse{Key: row.Info}, nil
}

// RotateKey promotes a PENDING key to primary and starts the overlap window for the previous primary.
// Callers that omit key_id in Sign() follow the primary automatically: rotation needs no client change.
func (s *Service) RotateKey(ctx context.Context, r *pb.RotateKeyRequest) (*pb.RotateKeyResponse, error) {
	if err := s.checkNotHalted(ctx); err != nil {
		return nil, err
	}
	return s.rotate(ctx, r)
}

func (s *Service) rotate(ctx context.Context, r *pb.RotateKeyRequest) (*pb.RotateKeyResponse, error) {
	c := callerOf(ctx)
	if r.NewKeyId == "" {
		return nil, bad("new_key_id is required")
	}
	if r.OverlapSeconds < 0 || r.OverlapSeconds > 90*24*3600 {
		return nil, bad("overlap_seconds must be between 0 and 90 days")
	}
	trigger := "manual"
	if c.Actor == "auto-rotation" {
		trigger = "auto"
	}
	oldID, ver, err := s.st.Rotate(ctx, r.NewKeyId, time.Duration(r.OverlapSeconds)*time.Second, s.cfg.MinPublishLead, r.Force,
		store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "KEY_ROTATED", SubjectType: "key", SubjectID: r.NewKeyId, Details: map[string]any{"reason": r.Reason}})
	if errors.Is(err, store.ErrNotFound) {
		metrics.RotationsTotal.WithLabelValues(trigger, "failed").Inc()
		return nil, status.Errorf(codes.NotFound, "key %q not found", r.NewKeyId)
	} else if err != nil {
		oc := "failed"
		if strings.Contains(err.Error(), "published only") {
			oc = "lead_time"
		}
		metrics.RotationsTotal.WithLabelValues(trigger, oc).Inc()
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	metrics.RotationsTotal.WithLabelValues(trigger, "success").Inc()
	if err := s.st.MarkRotated(ctx); err != nil {
		log.Printf("mark rotated: %v", err)
	}
	nr, _, err := s.loadKey(ctx, r.NewKeyId)
	if err != nil {
		return nil, err
	}
	out := &pb.RotateKeyResponse{NewPrimary: nr.Info, TrustVersion: ver}
	if oldID != "" {
		if or, _, err := s.loadKey(ctx, oldID); err == nil {
			out.PreviousPrimary = or.Info
		}
	}
	return out, nil
}

// ---- Sign ---------------------------------------------------------------------------------

func (s *Service) Sign(ctx context.Context, req *pb.SignRequest) (*pb.SignResponse, error) {
	c := callerOf(ctx)
	t0 := time.Now()
	rec, mp, warns, err := s.doSign(ctx, req, c)
	mode, ttype := modeLabel(req.GetMode()), typeLabel(req.GetTarget().GetType())
	if m, ok := req.GetInput().(*pb.SignRequest_Message); ok {
		metrics.SignMsgBytes.WithLabelValues(mode).Observe(float64(len(m.Message)))
	}
	if err != nil {
		st, _ := status.FromError(err)
		outcome := "rejected"
		if st.Code() == codes.Internal {
			outcome = "error"
		}
		hl := hashLabel(req.GetHashAlgorithm())
		if d := req.GetDigest(); d != nil {
			hl = hashLabel(d.Algorithm)
		}
		metrics.SignRequests.WithLabelValues(mode, hl, ttype, outcome).Inc()
		metrics.SignDuration.WithLabelValues(mode, outcome).Observe(time.Since(t0).Seconds())
		if outcome == "rejected" {
			metrics.SignRejections.WithLabelValues(metrics.RejectReason(st.Code().String(), st.Message())).Inc()
		}
		det := map[string]any{"code": st.Code().String(), "message": st.Message(), "key_id": req.GetKeyId(), "mode": req.GetMode().String(),
			"target_name": req.GetTarget().GetName(), "target_type": req.GetTarget().GetType().String(), "request_id": req.GetRequestId(), "reason": req.GetReason()}
		if aerr := s.st.Audit(ctx, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "SIGN_REJECTED", SubjectType: "key", SubjectID: req.GetKeyId(), Details: det}); aerr != nil {
			log.Printf("audit of rejection failed: %v", aerr)
		}
		return nil, err
	}
	metrics.SignRequests.WithLabelValues(mode, hashLabel(rec.HashAlgorithm), ttype, "success").Inc()
	metrics.SignDuration.WithLabelValues(mode, "success").Observe(time.Since(t0).Seconds())
	metrics.SignSourceBytes.WithLabelValues(mode).Add(float64(rec.TargetDigest.SourceSizeBytes))
	if len(warns) > 0 {
		metrics.SignWarnings.WithLabelValues("key_retiring").Inc()
	}
	return &pb.SignResponse{Record: rec, MPrime: mp, Warnings: warns}, nil
}

func bad(format string, a ...any) error { return status.Errorf(codes.InvalidArgument, format, a...) }

func normalizeTargetBytes(t pb.TargetType, msg []byte) ([]byte, map[string]any, error) {
	extra := map[string]any{}
	if t != pb.TargetType_TARGET_TYPE_CERTIFICATE && t != pb.TargetType_TARGET_TYPE_PUBLIC_KEY {
		return msg, extra, nil
	}
	if blk, _ := pem.Decode(msg); blk != nil { // PEM -> DER so the same object always signs the same bytes
		msg = blk.Bytes
		extra["normalized"] = "PEM decoded to DER"
	}
	if t == pb.TargetType_TARGET_TYPE_CERTIFICATE {
		crt, err := x509.ParseCertificate(msg)
		if err != nil {
			return nil, nil, bad("target is typed CERTIFICATE but does not parse as an X.509 certificate (PEM or DER): %v", err)
		}
		extra["cert_subject"], extra["cert_serial"], extra["cert_not_after"] = crt.Subject.String(), crt.SerialNumber.String(), crt.NotAfter.UTC().Format(time.RFC3339)
	}
	return msg, extra, nil
}

func (s *Service) doSign(ctx context.Context, req *pb.SignRequest, c Caller) (*pb.SignatureRecord, []byte, []string, error) {
	// ---- 1. static validation
	t := req.Target
	if t == nil || t.Type == pb.TargetType_TARGET_TYPE_UNSPECIFIED {
		return nil, nil, nil, bad("target.type is required")
	}
	if n := len(strings.TrimSpace(t.Name)); n == 0 || n > 256 {
		return nil, nil, nil, bad("target.name is required (1..256 chars) — it is what people will search for in the audit trail")
	}
	if len(t.Labels) > 16 {
		return nil, nil, nil, bad("at most 16 target labels")
	}
	for k, v := range t.Labels {
		if len(k) > 64 || len(v) > 256 {
			return nil, nil, nil, bad("label keys ≤64 and values ≤256 chars")
		}
	}
	if len(req.Reason) > 1024 || len(req.RequestId) > 128 || len(t.Uri) > 2048 || len(t.Service) > 256 {
		return nil, nil, nil, bad("reason ≤1024, request_id ≤128, uri ≤2048, service ≤256 chars")
	}
	if len(req.Context) > 255 {
		return nil, nil, nil, bad("context must be ≤255 bytes (FIPS 204)")
	}
	if req.Mode != pb.SigningMode_SIGNING_MODE_PURE && req.Mode != pb.SigningMode_SIGNING_MODE_HASH_ML_DSA {
		return nil, nil, nil, bad("mode is required: SIGNING_MODE_PURE or SIGNING_MODE_HASH_ML_DSA")
	}

	// ---- 2. key
	keyID, selected := req.KeyId, "explicit"
	if keyID == "" {
		prim, err := s.st.Primary(ctx)
		if err != nil {
			return nil, nil, nil, internalErr(err)
		}
		if prim == "" {
			return nil, nil, nil, status.Error(codes.FailedPrecondition, "there is no primary signing key right now: create the first key, or promote a PENDING key with RotateKey")
		}
		keyID, selected = prim, "primary"
	}
	row, p, err := s.loadKey(ctx, keyID)
	if err != nil {
		return nil, nil, nil, err
	}
	var warns []string
	k := row.Info
	if !k.SigningEnabled {
		switch k.State {
		case pb.KeyState_KEY_STATE_PENDING:
			return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "key %s is PENDING (published but not yet in use). Promote it with RotateKey, or leave key_id empty to use the primary", k.KeyId)
		case pb.KeyState_KEY_STATE_RETIRED, pb.KeyState_KEY_STATE_RETIRING:
			prim, _ := s.st.Primary(ctx)
			return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "key %s is RETIRED (its signing window closed). The current primary is %q — leave key_id empty to follow the primary automatically", k.KeyId, prim)
		default:
			return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "key %s is %s — it cannot sign", k.KeyId, stateName(k.State))
		}
	}
	if k.State == pb.KeyState_KEY_STATE_RETIRING {
		prim, _ := s.st.Primary(ctx)
		warns = append(warns, fmt.Sprintf("key %s is RETIRING: it may sign until %s. Switch to the primary (%s) — or omit key_id and follow it automatically.", k.KeyId, k.SigningNotAfter.AsTime().Format(time.RFC3339), prim))
	}

	// ---- 3. input -> (message | digest)
	var sig, mPrime []byte
	var recDigest *pb.Digest
	var hashAlg pb.HashAlgorithm
	details := map[string]any{"key_selected_by": selected, "key_id": row.Info.KeyId, "parameter_set": p.Name, "mode": req.Mode.String(), "target_type": t.Type.String(),
		"target_name": t.Name, "target_service": t.Service, "target_uri": t.Uri, "request_id": req.RequestId, "reason": req.Reason, "context_hex": hex.EncodeToString(req.Context)}

	switch req.Mode {
	case pb.SigningMode_SIGNING_MODE_PURE:
		msg, ok := req.Input.(*pb.SignRequest_Message)
		if !ok || len(msg.Message) == 0 {
			return nil, nil, nil, bad("PURE mode needs `message` (the full content). To sign only a digest use SIGNING_MODE_HASH_ML_DSA")
		}
		if int64(len(msg.Message)) > s.cfg.MaxMessageBytes {
			return nil, nil, nil, bad("message is %d bytes; PURE mode is capped at %d. Hash it client-side and use SIGNING_MODE_HASH_ML_DSA with `digest`", len(msg.Message), s.cfg.MaxMessageBytes)
		}
		m, extra, err := normalizeTargetBytes(t.Type, msg.Message)
		if err != nil {
			return nil, nil, nil, err
		}
		for k, v := range extra {
			details[k] = v
		}
		sig, err = s.kb.SignPure(ctx, row.Info.KeyId, p, row.EncSeed, m, req.Context)
		if err != nil {
			return nil, nil, nil, backendErr(err)
		}
		sum := sha256.Sum256(m)
		recDigest = &pb.Digest{Algorithm: pb.HashAlgorithm_SHA2_256, Value: sum[:], SourceSizeBytes: uint64(len(m))}

	case pb.SigningMode_SIGNING_MODE_HASH_ML_DSA:
		var digest []byte
		var size uint64
		switch in := req.Input.(type) {
		case *pb.SignRequest_Digest:
			if in.Digest == nil {
				return nil, nil, nil, bad("digest is empty")
			}
			hashAlg = in.Digest.Algorithm
			if req.HashAlgorithm != 0 && req.HashAlgorithm != hashAlg {
				return nil, nil, nil, bad("hash_algorithm (%s) and digest.algorithm (%s) disagree", req.HashAlgorithm, hashAlg)
			}
			digest, size = in.Digest.Value, in.Digest.SourceSizeBytes
		case *pb.SignRequest_Message:
			hashAlg = req.HashAlgorithm
		default:
			return nil, nil, nil, bad("HASH_ML_DSA needs either `digest` (preferred for big content) or `message` + hash_algorithm")
		}
		h, ok := mldsa.HashFor(hashAlg)
		if !ok {
			return nil, nil, nil, bad("hash algorithm is required and must be one of the approved list (see GetConfig)")
		}
		if s.cfg.EnforceHashStrength {
			if err := p.CheckHashStrength(h); err != nil {
				return nil, nil, nil, status.Error(codes.FailedPrecondition, err.Error())
			}
		}
		if m, ok := req.Input.(*pb.SignRequest_Message); ok {
			if int64(len(m.Message)) > s.cfg.MaxMessageBytes {
				return nil, nil, nil, bad("message is %d bytes; server-side hashing is capped at %d — hash client-side and send `digest`", len(m.Message), s.cfg.MaxMessageBytes)
			}
			mm, extra, err := normalizeTargetBytes(t.Type, m.Message)
			if err != nil {
				return nil, nil, nil, err
			}
			for k, v := range extra {
				details[k] = v
			}
			digest, size = mldsa.DigestBytes(h, mm), uint64(len(mm))
		}
		if len(digest) != h.Size {
			return nil, nil, nil, bad("%s digest must be exactly %d bytes (got %d)", h.Name, h.Size, len(digest))
		}
		sig, mPrime, err = s.kb.SignHash(ctx, row.Info.KeyId, p, row.EncSeed, req.Context, h, digest)
		if err != nil {
			return nil, nil, nil, backendErr(err)
		}
		recDigest = &pb.Digest{Algorithm: hashAlg, Value: digest, SourceSizeBytes: size}
		details["hash_algorithm"] = h.Name
	}
	details["digest_alg"], details["digest_hex"], details["source_size_bytes"] = recDigest.Algorithm.String(), hex.EncodeToString(recDigest.Value), recDigest.SourceSizeBytes

	// ---- 4. self-check before releasing: never hand out a signature we cannot verify
	var okSelf bool
	if req.Mode == pb.SigningMode_SIGNING_MODE_PURE {
		okSelf = true // pure self-verify needs the message; SignTo already validated lengths
	} else {
		okSelf = p.VerifyMPrime(row.Info.PublicKey, mPrime, sig)
	}
	if !okSelf {
		metrics.SelfVerifyFails.WithLabelValues().Inc()
		return nil, nil, nil, internalErr(errors.New("self-verification of fresh signature failed"))
	}

	// ---- 5. persist signature + audit event atomically
	now := time.Now().UTC().Truncate(time.Microsecond)
	rec := &pb.SignatureRecord{SignatureId: rid("sig_", 10), KeyId: row.Info.KeyId, ParameterSet: p.ID, Mode: req.Mode, HashAlgorithm: hashAlg,
		Context: req.Context, TargetDigest: recDigest, Target: t, Reason: req.Reason, RequestId: req.RequestId, Actor: c.Actor, CreatedAt: timestamppb.New(now), Signature: sig}
	if len(warns) > 0 {
		details["warnings"] = warns
	}
	details["signature_id"] = rec.SignatureId
	details["signature_sha256"] = hex.EncodeToString(func() []byte { x := sha256.Sum256(sig); return x[:] }())
	seq, err := s.st.InsertSignature(ctx, rec, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "SIGN_SUCCEEDED", SubjectType: "signature", SubjectID: rec.SignatureId, Details: details})
	if err != nil {
		return nil, nil, nil, internalErr(err)
	}
	rec.AuditSeq = seq
	return rec, mPrime, warns, nil
}

// ---- GetVerificationMaterial ---------------------------------------------------------------

type bundle struct {
	Version      int            `json:"version"`
	Note         string         `json:"note"`
	Algorithm    string         `json:"algorithm"`
	AlgorithmOID string         `json:"algorithmOid"`
	KeyID        string         `json:"keyId"`
	Fingerprint  string         `json:"fingerprintSha256"`
	PublicKeyB64 string         `json:"publicKeyB64"`
	PublicKeyPEM string         `json:"publicKeySpkiPem"`
	KeyState     string         `json:"keyStateAtExport"`
	Signature    *bundleSig     `json:"signature,omitempty"`
	Target       map[string]any `json:"target,omitempty"`
}
type bundleSig struct {
	ID            string `json:"id"`
	ValueB64      string `json:"valueB64"`
	Mode          string `json:"mode"`
	HashAlgorithm string `json:"hashAlgorithm,omitempty"`
	HashOID       string `json:"hashOid,omitempty"`
	DigestHex     string `json:"digestHex"`
	DigestAlg     string `json:"digestAlgorithm"`
	SourceSize    uint64 `json:"sourceSizeBytes"`
	ContextHex    string `json:"contextHex"`
	MPrimeHex     string `json:"mPrimeHex,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

func rebuildMPrime(rec *pb.SignatureRecord) []byte {
	if rec.Mode != pb.SigningMode_SIGNING_MODE_HASH_ML_DSA {
		return nil
	}
	h, ok := mldsa.HashFor(rec.HashAlgorithm)
	if !ok {
		return nil
	}
	m, _ := mldsa.BuildMPrimeHash(rec.Context, h, rec.TargetDigest.Value)
	return m
}

func (s *Service) GetVerificationMaterial(ctx context.Context, r *pb.GetVerificationMaterialRequest) (*pb.GetVerificationMaterialResponse, error) {
	c := callerOf(ctx)
	if (r.KeyId == "") == (r.SignatureId == "") {
		return nil, bad("provide exactly one of key_id or signature_id")
	}
	if r.SignatureId != "" {
		metrics.VMRequests.WithLabelValues("signature").Inc()
	} else {
		metrics.VMRequests.WithLabelValues("key").Inc()
	}
	var rec *pb.SignatureRecord
	keyID := r.KeyId
	if r.SignatureId != "" {
		var err error
		rec, err = s.st.GetSignature(ctx, r.SignatureId)
		if errors.Is(err, store.ErrNotFound) {
			return nil, status.Errorf(codes.NotFound, "signature %q not found", r.SignatureId)
		} else if err != nil {
			return nil, internalErr(err)
		}
		keyID = rec.KeyId
	}
	row, p, err := s.loadKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	key := row.Info
	out := &pb.GetVerificationMaterialResponse{Key: key, Signature: rec}
	b := bundle{Version: 1, Note: "ML-DSA verification bundle. Verify offline with `signctl verify` or any FIPS 204 implementation (see README §Verify elsewhere).",
		Algorithm: p.Name, AlgorithmOID: p.OID.String(), KeyID: key.KeyId, Fingerprint: key.FingerprintSha256,
		PublicKeyB64: base64.StdEncoding.EncodeToString(key.PublicKey), PublicKeyPEM: key.PublicKeyPem, KeyState: key.State.String()}
	switch key.State {
	case pb.KeyState_KEY_STATE_REVOKED:
		msg := fmt.Sprintf("⚠ Key was REVOKED at %s (%s).", key.RevokedAt.AsTime().Format(time.RFC3339), key.RevokeReason)
		switch {
		case rec != nil && key.CompromiseWindowStart != nil && rec.CreatedAt.AsTime().Before(key.CompromiseWindowStart.AsTime()):
			msg += " This signature was made BEFORE the compromise window (" + key.CompromiseWindowStart.AsTime().Format(time.RFC3339) + "), so it is still trusted."
		case key.CompromiseWindowStart != nil:
			msg += " Signatures made on/after " + key.CompromiseWindowStart.AsTime().Format(time.RFC3339) + " must be distrusted."
		default:
			msg += " No compromise window was recorded: distrust ALL signatures from this key."
		}
		out.Notes = append(out.Notes, msg)
	case pb.KeyState_KEY_STATE_RETIRING:
		out.Notes = append(out.Notes, fmt.Sprintf("Key is RETIRING (rotated out). It may still sign until %s; existing signatures stay valid.", key.SigningNotAfter.AsTime().Format(time.RFC3339)))
	case pb.KeyState_KEY_STATE_RETIRED:
		out.Notes = append(out.Notes, "Key is RETIRED: existing signatures stay verifiable indefinitely; it signs nothing new.")
	case pb.KeyState_KEY_STATE_PENDING:
		out.Notes = append(out.Notes, "Key is PENDING: published in advance so verifiers have it before cutover. It has not signed anything.")
	}
	if key.SupersededBy != "" {
		out.Notes = append(out.Notes, "Superseded by key "+key.SupersededBy+".")
	}
	if rec != nil {
		out.MPrime = rebuildMPrime(rec)
		bs := &bundleSig{ID: rec.SignatureId, ValueB64: base64.StdEncoding.EncodeToString(rec.Signature), Mode: rec.Mode.String(),
			DigestHex: hex.EncodeToString(rec.TargetDigest.Value), DigestAlg: rec.TargetDigest.Algorithm.String(), SourceSize: rec.TargetDigest.SourceSizeBytes,
			ContextHex: hex.EncodeToString(rec.Context), MPrimeHex: hex.EncodeToString(out.MPrime), CreatedAt: rec.CreatedAt.AsTime().Format(time.RFC3339Nano)}
		if h, ok := mldsa.HashFor(rec.HashAlgorithm); ok && rec.Mode == pb.SigningMode_SIGNING_MODE_HASH_ML_DSA {
			bs.HashAlgorithm, bs.HashOID = rec.HashAlgorithm.String(), h.OID.String()
			out.Notes = append(out.Notes, fmt.Sprintf("HashML-DSA (FIPS 204 Alg. 5): hash the content with %s, build M' = 0x01‖len(ctx)‖ctx‖DER(OID %s)‖digest, then ML-DSA.Verify_internal(pk, M', signature).", h.Name, h.OID))
		} else {
			out.Notes = append(out.Notes, "Pure ML-DSA (FIPS 204 Alg. 3): verify the ORIGINAL bytes with ML-DSA.Verify(pk, message, ctx, signature). The service does not retain content, so keep your copy.")
		}
		b.Signature = bs
		b.Target = map[string]any{"type": rec.Target.Type.String(), "name": rec.Target.Name, "uri": rec.Target.Uri, "service": rec.Target.Service, "labels": rec.Target.Labels}
	}
	j, _ := json.MarshalIndent(b, "", "  ")
	out.BundleJson = string(j)
	_ = s.st.Audit(ctx, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "VERIFICATION_MATERIAL_FETCHED", SubjectType: map[bool]string{true: "signature", false: "key"}[rec != nil],
		SubjectID: firstNonEmpty(r.SignatureId, r.KeyId), Details: map[string]any{"key_id": keyID, "key_state": key.State.String()}})
	return out, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---- Verify (convenience; trust still comes from the public key you pinned) ------------------

func (s *Service) Verify(ctx context.Context, r *pb.VerifyRequest) (*pb.VerifyResponse, error) {
	c := callerOf(ctx)
	var rec *pb.SignatureRecord
	keyID, sig, mode, hashAlg, sctx := r.KeyId, r.Signature, r.Mode, r.HashAlgorithm, r.Context
	if r.SignatureId != "" {
		var err error
		if rec, err = s.st.GetSignature(ctx, r.SignatureId); errors.Is(err, store.ErrNotFound) {
			return nil, status.Errorf(codes.NotFound, "signature %q not found", r.SignatureId)
		} else if err != nil {
			return nil, internalErr(err)
		}
		keyID, sig, mode, hashAlg, sctx = rec.KeyId, rec.Signature, rec.Mode, rec.HashAlgorithm, rec.Context
	}
	row, p, err := s.loadKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	pk := row.Info.PublicKey
	var valid bool
	var detail string
	switch mode {
	case pb.SigningMode_SIGNING_MODE_PURE:
		m, ok := r.Input.(*pb.VerifyRequest_Message)
		if !ok {
			return nil, bad("PURE signatures are verified against the original `message` bytes")
		}
		msg := m.Message
		if rec != nil {
			if mm, _, err := normalizeTargetBytes(rec.Target.Type, msg); err == nil {
				msg = mm
			}
		} else if len(msg) == 0 {
			return nil, bad("message is empty")
		}
		valid = p.VerifyPure(pk, msg, sctx, sig)
	case pb.SigningMode_SIGNING_MODE_HASH_ML_DSA:
		h, ok := mldsa.HashFor(hashAlg)
		if !ok {
			return nil, bad("hash_algorithm required")
		}
		var digest []byte
		switch in := r.Input.(type) {
		case *pb.VerifyRequest_Digest:
			if in.Digest.GetAlgorithm() != hashAlg {
				return nil, bad("digest algorithm must be %s for this signature (you sent %s)", hashAlg, in.Digest.GetAlgorithm())
			}
			digest = in.Digest.Value
		case *pb.VerifyRequest_Message:
			mm := in.Message
			if rec != nil {
				if x, _, err := normalizeTargetBytes(rec.Target.Type, mm); err == nil {
					mm = x
				}
			}
			digest = mldsa.DigestBytes(h, mm)
		default:
			return nil, bad("provide `digest` or `message`")
		}
		if len(digest) != h.Size {
			return nil, bad("%s digest must be %d bytes", h.Name, h.Size)
		}
		valid = p.VerifyHash(pk, sctx, h, digest, sig)
	default:
		return nil, bad("mode required")
	}
	trusted := valid
	revokedBefore := row.Info.State == pb.KeyState_KEY_STATE_REVOKED && rec != nil && row.Info.CompromiseWindowStart != nil && rec.CreatedAt.AsTime().Before(row.Info.CompromiseWindowStart.AsTime())
	switch {
	case !valid:
		detail = "INVALID — the signature does not match this content (wrong file, edited file, wrong hash, wrong context, or wrong key)."
	case revokedBefore:
		detail = "Valid, and TRUSTED: the key was revoked later (" + row.Info.RevokeReason + "), but this signature pre-dates the recorded compromise window."
	case row.Info.State == pb.KeyState_KEY_STATE_REVOKED:
		trusted = false
		detail = "Cryptographically valid, BUT the signing key has been REVOKED (" + row.Info.RevokeReason + ") and this signature is not known to pre-date the compromise. Do not trust it."
	case row.Info.State == pb.KeyState_KEY_STATE_PENDING:
		trusted = false
		detail = "Cryptographically valid, but the key is only PENDING and should never have signed. Investigate."
	case row.Info.State == pb.KeyState_KEY_STATE_RETIRED || row.Info.State == pb.KeyState_KEY_STATE_RETIRING:
		detail = "Valid. Signed by a rotated-out key; existing signatures remain trusted (current primary: " + func() string { p, _ := s.st.Primary(ctx); return p }() + ")."
	default:
		detail = "Valid — content matches the signature, signed by the current key."
	}
	res := "invalid"
	if valid && trusted {
		res = "trusted"
	} else if valid {
		res = "untrusted"
	}
	metrics.VerifyRequests.WithLabelValues(res).Inc()
	_ = s.st.Audit(ctx, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "VERIFY_CALLED", SubjectType: "signature", SubjectID: firstNonEmpty(r.SignatureId, keyID),
		Details: map[string]any{"valid": valid, "key_id": keyID, "mode": mode.String(), "key_state": row.Info.State.String()}})
	return &pb.VerifyResponse{Valid: valid, Trusted: trusted, Detail: detail, KeyState: row.Info.State.String()}, nil
}

// ---- tracking -----------------------------------------------------------------------------

func (s *Service) ListSignatures(ctx context.Context, r *pb.ListSignaturesRequest) (*pb.ListSignaturesResponse, error) {
	l, err := s.st.ListSignatures(ctx, r)
	if err != nil {
		return nil, internalErr(err)
	}
	return &pb.ListSignaturesResponse{Signatures: l}, nil
}

func (s *Service) ListAuditEvents(ctx context.Context, r *pb.ListAuditEventsRequest) (*pb.ListAuditEventsResponse, error) {
	l, err := s.st.ListAudit(ctx, r)
	if err != nil {
		return nil, internalErr(err)
	}
	return &pb.ListAuditEventsResponse{Events: l}, nil
}

func (s *Service) VerifyAuditChain(ctx context.Context, _ *pb.VerifyAuditChainRequest) (*pb.VerifyAuditChainResponse, error) {
	c := callerOf(ctx)
	res, err := s.st.VerifyChain(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	_ = s.st.Audit(ctx, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "AUDIT_CHAIN_VERIFIED", SubjectType: "audit", SubjectID: "chain",
		Details: map[string]any{"valid": res.Valid, "events_checked": res.EventsChecked, "head_hash": res.HeadHash}})
	return res, nil
}

func stateName(st pb.KeyState) string { return strings.TrimPrefix(st.String(), "KEY_STATE_") }
