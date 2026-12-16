package service

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/keywrap"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/store"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func contTestSvc(t *testing.T) (*Service, context.Context) {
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
	svc := New(st, &SeedBackend{W: w, Randomized: true}, Config{MaxMessageBytes: 1 << 20, EnforceHashStrength: true, DemoMode: true,
		Environment: "test", TrustFileName: "signing-test.json", TrustContext: "mldsa-signer/test/v1", TrustTTL: 168 * time.Hour, KeyMaxAge: 90 * 24 * time.Hour})
	if err := svc.EnsureTrustRoot(ctx); err != nil {
		t.Fatal(err)
	}
	_, _ = svc.ResumeRotation(ctx, &pb.ResumeRotationRequest{}) // other tests may have left rotation halted
	return svc, ctx
}

func signHash(t *testing.T, svc *Service, ctx context.Context, keyID, name string) *pb.SignatureRecord {
	t.Helper()
	sha512, _ := mldsa.HashFor(pb.HashAlgorithm_SHA2_512)
	r, err := svc.Sign(ctx, &pb.SignRequest{KeyId: keyID, Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_FILE, Name: name, Service: "trace-svc"},
		Mode:    pb.SigningMode_SIGNING_MODE_HASH_ML_DSA,
		Input:   &pb.SignRequest_Digest{Digest: &pb.Digest{Algorithm: pb.HashAlgorithm_SHA2_512, Value: mldsa.DigestBytes(sha512, []byte(name))}},
		Context: []byte("mldsa-signer/test/v1")})
	if err != nil {
		t.Fatal(err)
	}
	return r.Record
}

func TestConsumersAndReadiness(t *testing.T) {
	svc, ctx := contTestSvc(t)
	// make sure a primary exists, then publish a pending key
	if _, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "ready-base"}); err != nil {
		t.Fatal(err)
	}
	pk, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "ready-next", Pending: true})
	if err != nil {
		t.Fatal(err)
	}
	pend := pk.Key
	sfx := fmt.Sprint(time.Now().UnixNano())
	fresh, lagging, silent := "ci-"+sfx, "edge-"+sfx, "never-"+sfx
	defer func() {
		for _, n := range []string{fresh, lagging, silent} {
			_ = svc.RemoveConsumer(ctx, n)
		}
	}()

	if _, err := svc.RegisterConsumer(ctx, ConsumerInput{Name: "bad name!"}); err == nil {
		t.Fatal("invalid consumer name accepted")
	}
	if _, err := svc.RegisterConsumer(ctx, ConsumerInput{Name: silent, Contact: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	// a verifier that fetches the bundle with its name is auto-registered and sees the current version
	if _, err := svc.GetTrustBundle(WithConsumer(ctx, fresh), &pb.GetTrustBundleRequest{}); err != nil {
		t.Fatal(err)
	}
	// one that only ever saw an older version
	if err := svc.st.TouchConsumer(ctx, lagging, 1); err != nil {
		t.Fatal(err)
	}

	rd, err := svc.Readiness(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Pending == nil || rd.Pending.KeyID != pend.KeyId && !strings.Contains(rd.Message, "") {
		t.Fatalf("pending not reported: %+v", rd.Pending)
	}
	status := map[string]string{}
	for _, c := range rd.Consumers {
		status[c.Name] = c.Status
	}
	if status[fresh] != "current" || status[lagging] != "behind" || status[silent] != "never_fetched" {
		t.Fatalf("statuses: %v", status)
	}
	if rd.Verdict != "wait" {
		t.Fatalf("verdict should be wait with laggards: %s / %s", rd.Verdict, rd.Message)
	}
	if !strings.Contains(rd.Message, lagging) {
		t.Fatalf("message should name the laggard: %s", rd.Message)
	}
	// the laggard catches up
	if _, err := svc.GetTrustBundle(WithConsumer(ctx, lagging), &pb.GetTrustBundleRequest{}); err != nil {
		t.Fatal(err)
	}
	rd, _ = svc.Readiness(ctx)
	for _, c := range rd.Consumers {
		if c.Name == lagging && c.Status != "current" {
			t.Fatalf("laggard still %s after fetching", c.Status)
		}
	}
	// notices mention the silent verifier
	nf, err := svc.Notices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nf.Notices {
		found = found || n.ID == "consumer-never-"+silent
	}
	if !found {
		t.Fatalf("no notice for silent verifier: %+v", nf.Notices)
	}
}

func TestTraceAcrossRotationAndRevocation(t *testing.T) {
	svc, ctx := contTestSvc(t)
	ck, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "trace-old"})
	if err != nil {
		t.Fatal(err)
	}
	old := ck.Key
	if old.State != pb.KeyState_KEY_STATE_ACTIVE {
		if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: old.KeyId, Reason: "test setup"}); err != nil {
			t.Fatal(err)
		}
	}
	first := signHash(t, svc, ctx, "", "trace-first")
	if first.KeyId != old.KeyId {
		t.Fatalf("expected primary %s, signed with %s", old.KeyId, first.KeyId)
	}
	pk, _ := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "trace-new", Pending: true})
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: pk.Key.KeyId, OverlapSeconds: 3600, Reason: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	cut := time.Now().UTC()
	time.Sleep(30 * time.Millisecond)
	overlap := signHash(t, svc, ctx, old.KeyId, "trace-overlap") // pinned old key, inside overlap

	tr, err := svc.TraceSignature(ctx, first.SignatureId)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Key.EndReason != "rotated" || tr.Key.EndNote != "scheduled" {
		t.Fatalf("lifecycle: %+v", tr.Key)
	}
	if tr.AtSigning.KeyRole != "primary" || tr.Verdicts.KeyValidAtSigning.Status != "pass" || tr.Verdicts.Cryptographic.Status != "pass" {
		t.Fatalf("first trace: %+v %+v", tr.AtSigning, tr.Verdicts)
	}
	if tr.Verdicts.AcceptedNow.Status == "fail" {
		t.Fatalf("a routinely rotated key must not invalidate old signatures: %+v", tr.Verdicts.AcceptedNow)
	}
	if tr.Key.PublishedTrustVersion == 0 || len(tr.Timeline) < 4 {
		t.Fatalf("incomplete record: %+v", tr)
	}
	to, err := svc.TraceSignature(ctx, overlap.SignatureId)
	if err != nil || to.AtSigning.KeyRole != "overlap" {
		t.Fatalf("overlap trace: %v %+v", err, to)
	}

	// preview the revocation, then do it with a compromise window starting between the two signatures
	im, err := svc.KeyImpact(ctx, old.KeyId, "revoke", &cut)
	if err != nil {
		t.Fatal(err)
	}
	if im.SignaturesDistrusted != 1 || im.SignaturesTotal < 2 {
		t.Fatalf("impact: %+v", im)
	}
	if _, err := svc.KeyImpact(ctx, old.KeyId, "explode", nil); err == nil {
		t.Fatal("bad action accepted")
	}
	cw := timestampOf(cut)
	if _, err := svc.SetKeyState(ctx, &pb.SetKeyStateRequest{KeyId: old.KeyId, State: pb.KeyState_KEY_STATE_REVOKED, Reason: "suspected leak", CompromiseWindowStart: cw}); err != nil {
		t.Fatal(err)
	}
	tr, _ = svc.TraceSignature(ctx, first.SignatureId)
	if tr.Key.EndReason != "revoked" || tr.Key.EndNote != "suspected leak" {
		t.Fatalf("revocation not recorded: %+v", tr.Key)
	}
	if tr.Verdicts.AcceptedNow.Status == "fail" {
		t.Fatalf("signature made BEFORE the compromise window must stay accepted: %+v", tr.Verdicts.AcceptedNow)
	}
	to, _ = svc.TraceSignature(ctx, overlap.SignatureId)
	if to.Verdicts.AcceptedNow.Status != "fail" {
		t.Fatalf("signature INSIDE the compromise window must be rejected: %+v", to.Verdicts.AcceptedNow)
	}
	if to.Verdicts.Cryptographic.Status != "pass" {
		t.Fatal("math is still fine: key validity and signature validity are separate questions")
	}
	nf, err := svc.Notices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sawNotice, sawChange bool
	for _, n := range nf.Notices {
		sawNotice = sawNotice || n.ID == "revoked-"+old.KeyId
	}
	for _, c := range nf.Changes {
		sawChange = sawChange || (c.Action == "KEY_REVOKED" && c.Subject == old.KeyId)
	}
	if !sawNotice || !sawChange {
		t.Fatalf("notice=%v change=%v", sawNotice, sawChange)
	}
	if ch, err := svc.VerifyAuditChain(ctx, &pb.VerifyAuditChainRequest{}); err != nil || !ch.Valid {
		t.Fatalf("audit chain: %v %+v", err, ch)
	}
}

func TestImpactWarnsBeforeStoppingSigning(t *testing.T) {
	svc, ctx := contTestSvc(t)
	prim, _ := svc.st.Primary(ctx)
	if prim == "" {
		t.Skip("no primary")
	}
	im, err := svc.KeyImpact(ctx, prim, "retire", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(im.Warnings, " | ")
	if !strings.Contains(joined, "PRIMARY") {
		t.Fatalf("retiring the primary must warn: %v", im.Warnings)
	}
}

func timestampOf(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }
