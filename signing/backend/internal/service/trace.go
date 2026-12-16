package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Trace answers, for ONE signature: which key made it, was that key allowed to sign at that moment,
// is the math still right, and would a verifier accept it today. The three verdicts are separate on
// purpose: key validity, cryptographic validity and policy acceptance are different questions.
type Trace struct {
	Signature  TraceSignature `json:"signature"`
	Key        TraceKey       `json:"key"`
	AtSigning  AtSigning      `json:"at_signing"`
	Verdicts   Verdicts       `json:"verdicts"`
	Timeline   []TimelineItem `json:"timeline"`
	Notes      []string       `json:"notes"`
	MinVersion int64          `json:"verifier_needs_trust_version"`
}

type TraceSignature struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Mode      string    `json:"mode"`
	Hash      string    `json:"hash_algorithm"`
	Context   string    `json:"context"`
	Target    string    `json:"target"`
	Service   string    `json:"service"`
	Actor     string    `json:"actor"`
	AuditSeq  int64     `json:"audit_seq"`
	DigestHex string    `json:"digest_hex"`
}

// TraceKey is the full lifecycle record of the signing key.
type TraceKey struct {
	KeyID                 string     `json:"key_id"`
	Algorithm             string     `json:"algorithm"`
	Fingerprint           string     `json:"fingerprint_sha256"`
	StateNow              string     `json:"state_now"`
	PublishedAt           time.Time  `json:"published_at"`
	PublishedTrustVersion int64      `json:"published_trust_version"`
	TrustedFrom           *time.Time `json:"trusted_from"`
	TrustedUntil          *time.Time `json:"trusted_until"`
	EndReason             string     `json:"end_reason"` // "", rotated, retired, revoked
	EndNote               string     `json:"end_note"`
	Supersedes            string     `json:"supersedes"`
	SupersededBy          string     `json:"superseded_by"`
	RevokedAt             *time.Time `json:"revoked_at"`
	CompromiseWindowStart *time.Time `json:"compromise_window_start"`
}

type AtSigning struct {
	KeyRole  string `json:"key_role"` // primary | overlap | outside-window | before-window
	InWindow bool   `json:"in_window"`
	Detail   string `json:"detail"`
}

type Verdict struct {
	Status  string   `json:"status"` // pass | fail | unchecked | warn
	Summary string   `json:"summary"`
	Reasons []string `json:"reasons,omitempty"`
}

type Verdicts struct {
	KeyValidAtSigning Verdict `json:"key_valid_at_signing"`
	Cryptographic     Verdict `json:"cryptographic"`
	AcceptedNow       Verdict `json:"accepted_now"`
}

type TimelineItem struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // published | primary | signed | handover | window_closed | retired | revoked | compromise
	Title  string    `json:"title"`
	Detail string    `json:"detail"`
}

func (s *Service) TraceSignature(ctx context.Context, sigID string) (*Trace, error) {
	rec, err := s.st.GetSignature(ctx, sigID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Errorf(codes.NotFound, "signature %q not found", sigID)
	} else if err != nil {
		return nil, internalErr(err)
	}
	row, p, err := s.loadKey(ctx, rec.KeyId)
	if err != nil {
		return nil, err
	}
	k := row.Info
	lc, err := s.st.GetLifecycle(ctx, k.KeyId)
	if err != nil {
		return nil, internalErr(err)
	}
	signed := rec.CreatedAt.AsTime().UTC()
	t := &Trace{}
	t.Signature = TraceSignature{ID: rec.SignatureId, CreatedAt: signed, Mode: rec.Mode.String(), Hash: rec.HashAlgorithm.String(), Context: string(rec.Context),
		Target: rec.Target.Name, Service: rec.Target.Service, Actor: rec.Actor, AuditSeq: rec.AuditSeq, DigestHex: hex.EncodeToString(rec.TargetDigest.Value)}
	tm := func(x interface{ AsTime() time.Time }, ok bool) *time.Time {
		if !ok {
			return nil
		}
		v := x.AsTime().UTC()
		return &v
	}
	t.Key = TraceKey{KeyID: k.KeyId, Algorithm: p.Name, Fingerprint: k.FingerprintSha256, StateNow: stateName(k.State), PublishedAt: lc.PublishedAt.UTC(),
		PublishedTrustVersion: lc.PublishedTrustVersion, TrustedFrom: tm(k.SigningNotBefore, k.SigningNotBefore != nil), TrustedUntil: tm(k.SigningNotAfter, k.SigningNotAfter != nil),
		EndReason: lc.EndReason, EndNote: lc.EndNote, Supersedes: k.Supersedes, SupersededBy: k.SupersededBy,
		RevokedAt: tm(k.RevokedAt, k.RevokedAt != nil), CompromiseWindowStart: tm(k.CompromiseWindowStart, k.CompromiseWindowStart != nil)}
	t.MinVersion = lc.PublishedTrustVersion

	// ---- 1. was the KEY allowed to sign at that moment? (window only; revocation is judged separately)
	kv := Verdict{Status: "pass"}
	var succ *pb.KeyInfo
	if k.SupersededBy != "" {
		if sr, err := s.st.GetKey(ctx, k.SupersededBy); err == nil {
			succ = sr.Info
		}
	}
	switch {
	case k.SigningNotBefore != nil && signed.Before(k.SigningNotBefore.AsTime()):
		t.AtSigning = AtSigning{KeyRole: "before-window", Detail: "The signature pre-dates the moment this key was allowed to sign."}
		kv = Verdict{Status: "fail", Summary: "The key was not yet allowed to sign.", Reasons: []string{fmt.Sprintf("signed %s, window opened %s", signed.Format(time.RFC3339), k.SigningNotBefore.AsTime().Format(time.RFC3339))}}
	case k.SigningNotAfter != nil && signed.After(k.SigningNotAfter.AsTime()):
		t.AtSigning = AtSigning{KeyRole: "outside-window", Detail: "The signature was made after this key's signing window closed."}
		kv = Verdict{Status: "fail", Summary: "The key could no longer sign at that time.", Reasons: []string{fmt.Sprintf("signed %s, window closed %s", signed.Format(time.RFC3339), k.SigningNotAfter.AsTime().Format(time.RFC3339))}}
	case succ != nil && succ.SigningNotBefore != nil && !signed.Before(succ.SigningNotBefore.AsTime()):
		t.AtSigning = AtSigning{KeyRole: "overlap", InWindow: true, Detail: "A newer key (" + succ.KeyId + ") was already primary: this was signed during the overlap window by a caller that pinned the old key."}
		kv.Summary = "Inside the overlap window of a key that had already been superseded."
		kv.Status = "pass"
	default:
		t.AtSigning = AtSigning{KeyRole: "primary", InWindow: true, Detail: "The key was the primary signing key at that moment."}
		kv.Summary = "Inside the key's signing window, and it was the primary key."
	}
	t.Verdicts.KeyValidAtSigning = kv

	// ---- 2. cryptographic check (only possible when the digest is stored, i.e. HashML-DSA)
	if rec.Mode == pb.SigningMode_SIGNING_MODE_HASH_ML_DSA {
		if h, ok := mldsa.HashFor(rec.HashAlgorithm); ok && len(rec.TargetDigest.Value) == h.Size {
			if p.VerifyHash(k.PublicKey, rec.Context, h, rec.TargetDigest.Value, rec.Signature) {
				t.Verdicts.Cryptographic = Verdict{Status: "pass", Summary: "The stored signature verifies against the stored digest under this key."}
			} else {
				t.Verdicts.Cryptographic = Verdict{Status: "fail", Summary: "The stored signature does NOT verify. Treat the record as corrupted or tampered."}
			}
		} else {
			t.Verdicts.Cryptographic = Verdict{Status: "unchecked", Summary: "The stored digest does not match the recorded hash algorithm."}
		}
	} else {
		t.Verdicts.Cryptographic = Verdict{Status: "unchecked", Summary: "Pure ML-DSA signs the whole message, which the service does not keep. Check it on the Verify page with the original bytes."}
	}

	// ---- 3. would a verifier accept it today? (the same rules signctl applies to the trust bundle)
	b, _, _, err := s.buildBundle(ctx)
	if err != nil {
		return nil, err
	}
	pre := ""
	if rec.Mode == pb.SigningMode_SIGNING_MODE_HASH_ML_DSA {
		pre = rec.HashAlgorithm.String()
	}
	d := b.Check(k.KeyId, signed, pre, string(rec.Context), false)
	if d.Allowed {
		v := Verdict{Status: "pass", Summary: "Accepted under today's trust bundle.", Reasons: d.Warnings}
		if len(d.Warnings) > 0 {
			v.Status = "warn"
			v.Summary = "Accepted, with notes."
		}
		t.Verdicts.AcceptedNow = v
	} else {
		t.Verdicts.AcceptedNow = Verdict{Status: "fail", Summary: "A verifier following the trust bundle would reject it.", Reasons: d.Reasons}
	}
	if b.Defaults.Context != "" && string(rec.Context) != b.Defaults.Context {
		t.Notes = append(t.Notes, fmt.Sprintf("Signed with context %q, not the environment default %q. Verifiers that enforce the default will refuse it.", string(rec.Context), b.Defaults.Context))
	}

	// ---- notes
	switch lc.EndReason {
	case "rotated":
		t.Notes = append(t.Notes, "The key was replaced by routine rotation. This is NOT a compromise: the signature stays valid.")
	case "retired":
		t.Notes = append(t.Notes, "The key was retired manually. It is verify-only and the signature stays valid.")
	case "revoked":
		t.Notes = append(t.Notes, "The key was revoked ("+lc.EndNote+"). Whether this signature is still trusted depends on the compromise window (see verdict above).")
	}
	if lc.PublishedTrustVersion > 0 {
		t.Notes = append(t.Notes, fmt.Sprintf("A verifier needs trust version %d or newer to know this key.", lc.PublishedTrustVersion))
	}

	// ---- timeline
	add := func(at time.Time, kind, title, detail string) {
		t.Timeline = append(t.Timeline, TimelineItem{Time: at.UTC(), Kind: kind, Title: title, Detail: detail})
	}
	add(lc.PublishedAt, "published", "Key published to verifiers", fmt.Sprintf("trust version %d listed it as pending", lc.PublishedTrustVersion))
	if k.SigningNotBefore != nil {
		add(k.SigningNotBefore.AsTime(), "primary", "Key allowed to sign", "became the primary key")
	}
	add(signed, "signed", "This signature was made", fmt.Sprintf("by %s, audit event #%d", rec.Actor, rec.AuditSeq))
	if succ != nil && succ.SigningNotBefore != nil {
		add(succ.SigningNotBefore.AsTime(), "handover", "Handover to "+succ.KeyId, "new primary; this key entered its overlap window")
	}
	if k.SigningNotAfter != nil && k.State != pb.KeyState_KEY_STATE_REVOKED {
		add(k.SigningNotAfter.AsTime(), "window_closed", "Signing window closed", "verify-only from here; existing signatures stay valid")
	}
	if k.RetiredAt != nil {
		add(k.RetiredAt.AsTime(), "retired", "Key retired manually", lc.EndNote)
	}
	if k.CompromiseWindowStart != nil {
		add(k.CompromiseWindowStart.AsTime(), "compromise", "Compromise window starts", "signatures from here on are distrusted")
	}
	if k.RevokedAt != nil {
		add(k.RevokedAt.AsTime(), "revoked", "Key revoked", lc.EndNote)
	}
	sort.SliceStable(t.Timeline, func(i, j int) bool { return t.Timeline[i].Time.Before(t.Timeline[j].Time) })
	return t, nil
}
