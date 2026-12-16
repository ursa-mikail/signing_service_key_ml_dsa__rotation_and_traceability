package service

import (
	"context"
	"log"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/metrics"
	"mldsasigner/internal/mldsa"
)

// Snapshot implements metrics.Snapshotter: a consistent read of everything the DB-backed gauges need.
func (s *Service) Snapshot() (*metrics.Snapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out := &metrics.Snapshot{}
	var err error
	if out.KeysByState, _, err = s.st.StateCounts(ctx); err != nil {
		return nil, err
	}
	prim, _ := s.st.Primary(ctx)
	out.PrimaryKeyID = prim
	if prim != "" {
		if row, err := s.st.GetKey(ctx, prim); err == nil {
			if p, err := mldsa.ParamsFor(row.Info.ParameterSet); err == nil {
				out.PrimaryAlgorithm = p.Name
			}
			if row.Info.SigningNotBefore != nil {
				out.PrimaryAgeSecs = time.Since(row.Info.SigningNotBefore.AsTime()).Seconds()
			}
		}
	}
	rot, err := s.st.GetRotation(ctx)
	if err != nil {
		return nil, err
	}
	out.RotationMode, out.RotationHalted = rot.Mode, rot.Halted
	out.IntervalSecs, out.OverlapSecs = float64(rot.IntervalSeconds), float64(rot.OverlapSeconds)
	if rot.NextRotationAt != nil {
		out.NextRotationUnix = float64(rot.NextRotationAt.Unix())
	}
	if rot.LastRotationAt != nil {
		out.LastRotationUnix = float64(rot.LastRotationAt.Unix())
	}
	ver, _, err := s.st.TrustState(ctx)
	if err != nil {
		return nil, err
	}
	out.TrustVersion = float64(ver)
	for _, n := range out.KeysByState {
		out.TrustKeys += float64(n)
	}
	if out.AuditByAction, err = s.st.AuditCountsByAction(ctx); err != nil {
		return nil, err
	}
	head, err := s.st.AuditHeadSeq(ctx)
	if err != nil {
		return nil, err
	}
	out.AuditHeadSeq = float64(head)
	if out.SignaturesByMode, err = s.st.SignatureCountsByMode(ctx); err != nil {
		return nil, err
	}
	out.SignaturesByKey = map[string]int64{}
	if prim != "" {
		if n, err := s.st.SignatureCountForKey(ctx, prim); err == nil {
			out.SignaturesByKey[prim] = n
		}
	}
	return out, nil
}

// RunAuditVerifier re-computes the whole audit hash chain on a schedule and exports the result.
// It deliberately does NOT write an audit event per run (that would grow the log forever).
func (s *Service) RunAuditVerifier(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	run := func() {
		t0 := time.Now()
		res, err := s.st.VerifyChain(ctx)
		if err != nil {
			log.Printf("audit verifier: %v", err)
			return
		}
		metrics.AuditChainDuration.Set(time.Since(t0).Seconds())
		metrics.AuditChainEvents.Set(float64(res.EventsChecked))
		metrics.AuditChainLast.Set(float64(time.Now().Unix()))
		if res.Valid {
			metrics.AuditChainValid.Set(1)
		} else {
			metrics.AuditChainValid.Set(0)
			log.Printf("!!! AUDIT CHAIN BROKEN at event %d: %s", res.FirstBadSeq, res.Message)
		}
	}
	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
		return
	}
	run()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// ---- label helpers (bounded vocabularies) ----------------------------------------------------

func modeLabel(m pb.SigningMode) string {
	switch m {
	case pb.SigningMode_SIGNING_MODE_PURE:
		return "pure"
	case pb.SigningMode_SIGNING_MODE_HASH_ML_DSA:
		return "hash_ml_dsa"
	}
	return "unspecified"
}

func hashLabel(h pb.HashAlgorithm) string {
	if h == pb.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		return "none"
	}
	return strings.ToLower(h.String())
}

func typeLabel(t pb.TargetType) string {
	if t == pb.TargetType_TARGET_TYPE_UNSPECIFIED {
		return "unspecified"
	}
	return strings.ToLower(strings.TrimPrefix(t.String(), "TARGET_TYPE_"))
}
