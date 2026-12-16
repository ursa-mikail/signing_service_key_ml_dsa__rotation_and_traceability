package service

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/metrics"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var prefixRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

func tsOrNil(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func (s *Service) rotationStatus(ctx context.Context) (*pb.RotationStatus, error) {
	r, err := s.st.GetRotation(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	pend, _ := s.st.PendingCount(ctx)
	min := s.cfg.MinAutoRotationSecs
	if min <= 0 {
		min = 1
	}
	return &pb.RotationStatus{
		Policy: &pb.RotationPolicy{Mode: r.Mode, IntervalSeconds: r.IntervalSeconds, OverlapSeconds: r.OverlapSeconds, ParameterSet: r.ParameterSet, KeyPrefix: r.KeyPrefix},
		Halted: r.Halted, HaltedBy: r.HaltedBy, HaltedReason: r.HaltedReason, HaltedAt: tsOrNil(r.HaltedAt),
		NextRotationAt: tsOrNil(r.NextRotationAt), LastRotationAt: tsOrNil(r.LastRotationAt), ServerTime: timestamppb.Now(),
		PrimaryKeyId: prim, PendingCount: int32(pend), MinIntervalSeconds: min,
	}, nil
}

func (s *Service) GetRotationStatus(ctx context.Context, _ *pb.GetRotationStatusRequest) (*pb.RotationStatus, error) {
	return s.rotationStatus(ctx)
}

func (s *Service) checkNotHalted(ctx context.Context) error {
	r, err := s.st.GetRotation(ctx)
	if err != nil {
		return internalErr(err)
	}
	if r.Halted {
		trig := "manual"
		if callerOf(ctx).Actor == "auto-rotation" {
			trig = "auto"
		}
		metrics.RotationsTotal.WithLabelValues(trig, "halted").Inc()
		return status.Errorf(codes.FailedPrecondition, "key rotation is HALTED by %s (%q). Signing continues with the current primary; resume rotation first", r.HaltedBy, r.HaltedReason)
	}
	return nil
}

func (s *Service) SetRotationPolicy(ctx context.Context, r *pb.SetRotationPolicyRequest) (*pb.RotationStatus, error) {
	c := callerOf(ctx)
	p := r.GetPolicy()
	if p == nil || (p.Mode != "manual" && p.Mode != "auto") {
		return nil, bad(`mode must be "manual" or "auto"`)
	}
	min := s.cfg.MinAutoRotationSecs
	if min <= 0 {
		min = 1
	}
	if p.Mode == "auto" && (p.IntervalSeconds < min || p.IntervalSeconds > 5*365*24*3600) {
		return nil, bad("interval must be between %d second(s) and 5 years", min)
	}
	if p.IntervalSeconds <= 0 {
		cur, _ := s.st.GetRotation(ctx)
		p.IntervalSeconds = cur.IntervalSeconds
	}
	if p.OverlapSeconds < 0 || p.OverlapSeconds > 90*24*3600 {
		return nil, bad("overlap must be between 0 and 90 days")
	}
	if p.ParameterSet == pb.ParameterSet_PARAMETER_SET_UNSPECIFIED {
		p.ParameterSet = pb.ParameterSet_ML_DSA_65
	}
	if _, err := mldsa.ParamsFor(p.ParameterSet); err != nil {
		return nil, bad("%v", err)
	}
	if p.KeyPrefix == "" {
		p.KeyPrefix = "auto"
	}
	if !prefixRe.MatchString(p.KeyPrefix) {
		return nil, bad("key_prefix must match %s", prefixRe)
	}
	err := s.st.SetRotationPolicy(ctx, p.Mode, p.IntervalSeconds, p.OverlapSeconds, p.ParameterSet, p.KeyPrefix, c.Actor,
		store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "ROTATION_POLICY_CHANGED", SubjectType: "rotation", SubjectID: "policy",
			Details: map[string]any{"mode": p.Mode, "interval_seconds": p.IntervalSeconds, "overlap_seconds": p.OverlapSeconds, "parameter_set": p.ParameterSet.String(), "key_prefix": p.KeyPrefix}})
	if err != nil {
		return nil, internalErr(err)
	}
	return s.rotationStatus(ctx)
}

// HaltRotation is the emergency brake: NO rotation (manual or automatic) happens until ResumeRotation.
// Signing keeps working with the current primary; retire/revoke remain available.
func (s *Service) HaltRotation(ctx context.Context, r *pb.HaltRotationRequest) (*pb.RotationStatus, error) {
	c := callerOf(ctx)
	if strings.TrimSpace(r.Reason) == "" {
		return nil, bad("a reason is required to halt rotation")
	}
	if cur, _ := s.st.GetRotation(ctx); cur != nil && cur.Halted {
		return nil, status.Errorf(codes.FailedPrecondition, "rotation is already halted by %s", cur.HaltedBy)
	}
	if err := s.st.SetHalted(ctx, true, c.Actor, r.Reason, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "ROTATION_HALTED",
		SubjectType: "rotation", SubjectID: "policy", Details: map[string]any{"reason": r.Reason}}); err != nil {
		return nil, internalErr(err)
	}
	return s.rotationStatus(ctx)
}

func (s *Service) ResumeRotation(ctx context.Context, _ *pb.ResumeRotationRequest) (*pb.RotationStatus, error) {
	c := callerOf(ctx)
	if cur, _ := s.st.GetRotation(ctx); cur != nil && !cur.Halted {
		return nil, status.Error(codes.FailedPrecondition, "rotation is not halted")
	}
	if err := s.st.SetHalted(ctx, false, c.Actor, "", store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "ROTATION_RESUMED",
		SubjectType: "rotation", SubjectID: "policy", Details: map[string]any{}}); err != nil {
		return nil, internalErr(err)
	}
	return s.rotationStatus(ctx)
}

// createPending publishes the next key (PENDING) using the policy's algorithm and prefix.
func (s *Service) createPending(ctx context.Context, pol *store.Rotation) (string, error) {
	id := fmt.Sprintf("%s-%s-%s", pol.KeyPrefix, time.Now().UTC().Format("20060102t150405z"), rid("", 2))
	r, err := s.CreateKey(ctx, &pb.CreateKeyRequest{KeyId: id, ParameterSet: pol.ParameterSet, Pending: true, Label: "created by rotation"})
	if err != nil {
		return "", err
	}
	return r.Key.KeyId, nil
}

// RotateNow: immediate manual rotation. Uses the oldest pending key, or creates one first.
func (s *Service) RotateNow(ctx context.Context, r *pb.RotateNowRequest) (*pb.RotateKeyResponse, error) {
	if err := s.checkNotHalted(ctx); err != nil {
		return nil, err
	}
	pol, err := s.st.GetRotation(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	overlap := r.OverlapSeconds
	if overlap < 0 {
		overlap = pol.OverlapSeconds
	}
	id, err := s.st.OldestPending(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	if id == "" {
		if id, err = s.createPending(ctx, pol); err != nil {
			return nil, err
		}
	}
	reason := r.Reason
	if reason == "" {
		reason = "manual rotate-now"
	}
	return s.rotate(ctx, &pb.RotateKeyRequest{NewKeyId: id, OverlapSeconds: overlap, Reason: reason, Force: r.Force})
}

// TickAutoRotation is one scheduler step (called twice a second by RunAutoRotation; exported for tests).
//  1. If a rotation is due, atomically claim it (one winner across replicas) and rotate in the oldest pending key.
//  2. Keep exactly one PENDING key published ahead of time so verifiers always know the next key.
func (s *Service) TickAutoRotation(ctx context.Context) {
	ctx = WithCaller(ctx, "auto-rotation", "")
	pol, err := s.st.GetRotation(ctx)
	if err != nil || pol.Mode != "auto" || pol.Halted {
		return
	}
	if due, ok, err := s.st.ClaimDue(ctx); err != nil {
		log.Printf("auto-rotation: claim: %v", err)
		return
	} else if ok {
		id, err := s.st.OldestPending(ctx)
		if err == nil && id == "" {
			id, err = s.createPending(ctx, due)
		}
		if err == nil {
			_, err = s.rotate(ctx, &pb.RotateKeyRequest{NewKeyId: id, OverlapSeconds: due.OverlapSeconds,
				Reason: fmt.Sprintf("automatic rotation every %ds", due.IntervalSeconds)})
		}
		if err != nil {
			log.Printf("auto-rotation failed: %v", err)
		}
	}
	if n, err := s.st.PendingCount(ctx); err == nil && n == 0 {
		if _, err := s.createPending(ctx, pol); err != nil {
			log.Printf("auto-rotation: pre-publish next key: %v", err)
		}
	}
}

// RunAutoRotation blocks until ctx is cancelled.
func (s *Service) RunAutoRotation(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.TickAutoRotation(ctx)
		}
	}
}
