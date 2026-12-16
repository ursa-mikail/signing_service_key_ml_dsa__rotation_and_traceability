package service

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/keywrap"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"
	"mldsasigner/internal/trust"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Integration test: needs Postgres.  TEST_DATABASE_URL=postgres://... go test ./internal/service
func TestEndToEnd(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := WithCaller(context.Background(), "tester", "127.0.0.1")
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := keywrap.New(make([]byte, 32))
	svc := New(st, &SeedBackend{W: w, Randomized: true}, Config{MaxMessageBytes: 1 << 20, EnforceHashStrength: true, DemoMode: true})

	ck, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_87, Label: "t"})
	if err != nil {
		t.Fatal(err)
	}
	k := ck.Key
	if k.State != pb.KeyState_KEY_STATE_ACTIVE { // shared test DB already had a primary
		if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: k.KeyId}); err != nil {
			t.Fatal(err)
		}
	}
	tgt := &pb.Target{Type: pb.TargetType_TARGET_TYPE_FILE, Name: "f"}
	sha512, _ := mldsa.HashFor(pb.HashAlgorithm_SHA2_512)
	d := mldsa.DigestBytes(sha512, []byte("payload"))

	// HashML-DSA via client digest verifies for matching content only
	r, err := svc.Sign(ctx, &pb.SignRequest{KeyId: k.KeyId, Target: tgt, Mode: pb.SigningMode_SIGNING_MODE_HASH_ML_DSA,
		Input: &pb.SignRequest_Digest{Digest: &pb.Digest{Algorithm: pb.HashAlgorithm_SHA2_512, Value: d}}, Context: []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	ok, _ := svc.Verify(ctx, &pb.VerifyRequest{SignatureId: r.Record.SignatureId, Input: &pb.VerifyRequest_Message{Message: []byte("payload")}})
	bad, _ := svc.Verify(ctx, &pb.VerifyRequest{SignatureId: r.Record.SignatureId, Input: &pb.VerifyRequest_Message{Message: []byte("payloaD")}})
	if !ok.Valid || bad.Valid {
		t.Fatalf("verify: good=%v bad=%v", ok.Valid, bad.Valid)
	}

	// policy: SHA-256 is too weak for ML-DSA-87
	_, err = svc.Sign(ctx, &pb.SignRequest{KeyId: k.KeyId, Target: tgt, Mode: pb.SigningMode_SIGNING_MODE_HASH_ML_DSA, HashAlgorithm: pb.HashAlgorithm_SHA2_256,
		Input: &pb.SignRequest_Message{Message: []byte("x")}})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition, got %v", err)
	}
	// PURE refuses digests and oversize messages
	if _, err = svc.Sign(ctx, &pb.SignRequest{KeyId: k.KeyId, Target: tgt, Mode: pb.SigningMode_SIGNING_MODE_PURE,
		Input: &pb.SignRequest_Digest{Digest: &pb.Digest{Algorithm: pb.HashAlgorithm_SHA2_512, Value: d}}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("pure+digest: %v", err)
	}
	if _, err = svc.Sign(ctx, &pb.SignRequest{KeyId: k.KeyId, Target: tgt, Mode: pb.SigningMode_SIGNING_MODE_PURE,
		Input: &pb.SignRequest_Message{Message: make([]byte, 2<<20)}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversize: %v", err)
	}
	// revoked keys cannot sign, and verification material warns
	if _, err = svc.SetKeyState(ctx, &pb.SetKeyStateRequest{KeyId: k.KeyId, State: pb.KeyState_KEY_STATE_REVOKED, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Sign(ctx, &pb.SignRequest{KeyId: k.KeyId, Target: tgt, Mode: pb.SigningMode_SIGNING_MODE_PURE,
		Input: &pb.SignRequest_Message{Message: []byte("x")}}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("revoked key signed: %v", err)
	}
	vm, err := svc.GetVerificationMaterial(ctx, &pb.GetVerificationMaterialRequest{SignatureId: r.Record.SignatureId})
	if err != nil || len(vm.Notes) == 0 || len(vm.MPrime) == 0 {
		t.Fatalf("verification material: %v %+v", err, vm)
	}
	// audit chain stays valid and records the rejections
	ch, err := svc.VerifyAuditChain(ctx, &pb.VerifyAuditChainRequest{})
	if err != nil || !ch.Valid {
		t.Fatalf("chain: %v %+v", err, ch)
	}
	ev, _ := svc.ListAuditEvents(ctx, &pb.ListAuditEventsRequest{Action: "SIGN_REJECTED"})
	if len(ev.Events) < 3 {
		t.Fatalf("expected >=3 rejected events, got %d", len(ev.Events))
	}
}

func TestRotationContinuity(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := WithCaller(context.Background(), "tester", "127.0.0.1")
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := keywrap.New(make([]byte, 32))
	svc := New(st, &SeedBackend{W: w, Randomized: true}, Config{MaxMessageBytes: 1 << 20, EnforceHashStrength: true, Environment: "non-production", TrustFileName: "signing-np.json", TrustContext: "ctx/np", TrustTTL: time.Hour})
	if err := svc.EnsureTrustRoot(ctx); err != nil {
		t.Fatal(err)
	}
	mk := func(id string, pending bool) *pb.KeyInfo {
		r, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{KeyId: id, ParameterSet: pb.ParameterSet_ML_DSA_65, Pending: pending})
		if err != nil {
			t.Fatal(err)
		}
		return r.Key
	}
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e9)
	k1, k2 := "rot-a-"+suffix, "rot-b-"+suffix
	// make k1 the primary (promote if a primary already exists from other tests)
	a := mk(k1, true)
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: a.KeyId, OverlapSeconds: 0}); err != nil {
		t.Fatal(err)
	}
	sign := func(keyID string) (*pb.SignResponse, error) {
		return svc.Sign(ctx, &pb.SignRequest{KeyId: keyID, Mode: pb.SigningMode_SIGNING_MODE_PURE, Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_OTHER, Name: "x"}, Input: &pb.SignRequest_Message{Message: []byte("m")}})
	}
	// 1. publish the next key early: pending keys appear in the trust bundle but cannot sign
	b := mk(k2, true)
	if b.State != pb.KeyState_KEY_STATE_PENDING {
		t.Fatalf("want PENDING got %v", b.State)
	}
	if _, err := sign(k2); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("pending key signed: %v", err)
	}
	tb1, err := svc.GetTrustBundle(ctx, &pb.GetTrustBundleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// 2. a caller that omits key_id signs with the primary
	r1, err := sign("")
	if err != nil || r1.Record.KeyId != k1 {
		t.Fatalf("primary sign: %v %v", err, r1)
	}
	// 3. rotate with a 1h overlap: SAME CALL (no key_id) now uses the new key; old key still works (with a warning)
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: k2, OverlapSeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	r2, err := sign("")
	if err != nil || r2.Record.KeyId != k2 {
		t.Fatalf("after rotation: %v", err)
	}
	r3, err := sign(k1)
	if err != nil || len(r3.Warnings) == 0 {
		t.Fatalf("old key inside overlap should sign with a warning: %v %v", err, r3)
	}
	// 4. old signatures still verify and are trusted
	v, err := svc.Verify(ctx, &pb.VerifyRequest{SignatureId: r1.Record.SignatureId, Input: &pb.VerifyRequest_Message{Message: []byte("m")}})
	if err != nil || !v.Valid || !v.Trusted {
		t.Fatalf("old signature after rotation: %v %+v", err, v)
	}
	// 5. end the overlap early: old key can no longer sign, error says how to follow the primary
	if _, err := svc.SetKeyState(ctx, &pb.SetKeyStateRequest{KeyId: k1, State: pb.KeyState_KEY_STATE_RETIRED}); err != nil {
		t.Fatal(err)
	}
	if _, err := sign(k1); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("retired key signed: %v", err)
	}
	// 6. trust version advanced; bundle verifies under the root; rollback is detected
	tb2, err := svc.GetTrustBundle(ctx, &pb.GetTrustBundleRequest{})
	if err != nil || tb2.TrustVersion <= tb1.TrustVersion {
		t.Fatalf("trust version did not advance: %v %d <= %d", err, tb2.TrustVersion, tb1.TrustVersion)
	}
	bun, err := trust.VerifyBundle([]byte(tb2.BundleJson), tb2.Signature, tb2.RootPublicKeyPem, time.Now(), tb1.TrustVersion)
	if err != nil || bun.PrimaryKeyID != k2 || bun.Find(k1).State != "retired" || bun.Find(k2).State != "active" {
		t.Fatalf("bundle: %v %+v", err, bun)
	}
	if _, err := trust.VerifyBundle([]byte(tb1.BundleJson), tb1.Signature, tb1.RootPublicKeyPem, time.Now(), tb2.TrustVersion); err == nil {
		t.Fatal("rollback to the older bundle must be rejected")
	}
	if d := bun.Check(k1, r1.Record.CreatedAt.AsTime(), "", "", false); !d.Allowed {
		t.Fatalf("old signature must remain trusted: %s", d)
	}
	// 7. revoking the primary clears it: signing without key_id fails loudly until a new key is promoted
	if _, err := svc.SetKeyState(ctx, &pb.SetKeyStateRequest{KeyId: k2, State: pb.KeyState_KEY_STATE_REVOKED, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sign(""); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no-primary sign should fail: %v", err)
	}
}

func TestRotationControl(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := WithCaller(context.Background(), "tester", "127.0.0.1")
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := keywrap.New(make([]byte, 32))
	svc := New(st, &SeedBackend{W: w, Randomized: true}, Config{MaxMessageBytes: 1 << 20, EnforceHashStrength: true, Environment: "non-production",
		TrustFileName: "signing-np.json", TrustContext: "ctx/np", TrustTTL: time.Hour, MinAutoRotationSecs: 1})
	if err := svc.EnsureTrustRoot(ctx); err != nil {
		t.Fatal(err)
	}
	primary := func() string {
		s, _ := svc.GetRotationStatus(ctx, &pb.GetRotationStatusRequest{})
		return s.PrimaryKeyId
	}
	sign := func() error {
		_, err := svc.Sign(ctx, &pb.SignRequest{Mode: pb.SigningMode_SIGNING_MODE_PURE, Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_OTHER, Name: "x"}, Input: &pb.SignRequest_Message{Message: []byte("m")}})
		return err
	}
	// ensure there is a primary
	if primary() == "" {
		if _, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{}); err != nil {
			t.Fatal(err)
		}
	}

	// validation
	if _, err := svc.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{Policy: &pb.RotationPolicy{Mode: "auto", IntervalSeconds: 0}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("interval 0 accepted: %v", err)
	}

	// 1. auto every 1s, overlap 0
	stt, err := svc.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{Policy: &pb.RotationPolicy{Mode: "auto", IntervalSeconds: 1, OverlapSeconds: 0, KeyPrefix: "tauto"}})
	if err != nil || stt.NextRotationAt == nil {
		t.Fatalf("policy: %v %+v", err, stt)
	}
	svc.TickAutoRotation(ctx) // not due yet, but must pre-publish a pending key
	if s, _ := svc.GetRotationStatus(ctx, &pb.GetRotationStatusRequest{}); s.PendingCount < 1 {
		t.Fatal("auto mode must keep a pending key published ahead of time")
	}
	p0 := primary()
	time.Sleep(1200 * time.Millisecond)
	svc.TickAutoRotation(ctx)
	p1 := primary()
	if p1 == p0 {
		t.Fatal("auto-rotation did not rotate when due")
	}
	if err := sign(); err != nil {
		t.Fatalf("signing broke during auto rotation: %v", err)
	}

	// 2. HALT: needs a reason; blocks auto + manual; signing continues
	if _, err := svc.HaltRotation(ctx, &pb.HaltRotationRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatal("halt without reason must be rejected")
	}
	hs, err := svc.HaltRotation(ctx, &pb.HaltRotationRequest{Reason: "incident 42"})
	if err != nil || !hs.Halted || hs.NextRotationAt != nil {
		t.Fatalf("halt: %v %+v", err, hs)
	}
	time.Sleep(1200 * time.Millisecond)
	svc.TickAutoRotation(ctx)
	if primary() != p1 {
		t.Fatal("rotation happened while halted")
	}
	if _, err := svc.RotateNow(ctx, &pb.RotateNowRequest{OverlapSeconds: 0}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("manual rotation must be blocked while halted: %v", err)
	}
	if err := sign(); err != nil {
		t.Fatalf("signing must continue while halted: %v", err)
	}

	// 3. RESUME restarts the clock
	rs, err := svc.ResumeRotation(ctx, &pb.ResumeRotationRequest{})
	if err != nil || rs.Halted || rs.NextRotationAt == nil {
		t.Fatalf("resume: %v %+v", err, rs)
	}
	svc.TickAutoRotation(ctx)
	if primary() != p1 {
		t.Fatal("rotated immediately after resume; the interval should restart")
	}
	time.Sleep(1200 * time.Millisecond)
	svc.TickAutoRotation(ctx)
	if primary() == p1 {
		t.Fatal("did not rotate after resume + interval")
	}

	// 4. manual, immediate
	if _, err := svc.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{Policy: &pb.RotationPolicy{Mode: "manual", IntervalSeconds: 1, OverlapSeconds: 3600}}); err != nil {
		t.Fatal(err)
	}
	p2 := primary()
	rn, err := svc.RotateNow(ctx, &pb.RotateNowRequest{OverlapSeconds: -1})
	if err != nil || rn.NewPrimary.KeyId == p2 || rn.PreviousPrimary.KeyId != p2 || rn.PreviousPrimary.State != pb.KeyState_KEY_STATE_RETIRING {
		t.Fatalf("rotate-now: %v %+v", err, rn)
	}
	time.Sleep(1200 * time.Millisecond)
	svc.TickAutoRotation(ctx) // manual mode: scheduler must stay idle
	if primary() != rn.NewPrimary.KeyId {
		t.Fatal("scheduler rotated in manual mode")
	}
}

func TestPublishLeadTime(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := WithCaller(context.Background(), "tester", "127.0.0.1")
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := keywrap.New(make([]byte, 32))
	svc := New(st, &SeedBackend{W: w, Randomized: true}, Config{MaxMessageBytes: 1 << 20, Environment: "np", TrustFileName: "x.json", TrustTTL: time.Hour, MinAutoRotationSecs: 1, MinPublishLead: 2 * time.Second})
	if _, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{}); err != nil { // ensures a primary exists (no-op pending if one does)
		t.Fatal(err)
	}
	k, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{Pending: true})
	if err != nil {
		t.Fatal(err)
	}
	// a pending key that verifiers have not had time to learn cannot become primary...
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: k.Key.KeyId}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("fresh key promoted despite the lead time: %v", err)
	}
	// ...unless an operator explicitly overrides (audited)
	k2, _ := svc.CreateKey(ctx, &pb.CreateKeyRequest{Pending: true})
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: k2.Key.KeyId, Force: true}); err != nil {
		t.Fatalf("emergency override failed: %v", err)
	}
	// ...and after the lead time passes the normal path works
	time.Sleep(2100 * time.Millisecond)
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: k.Key.KeyId}); err != nil {
		t.Fatalf("aged key could not be promoted: %v", err)
	}
}
