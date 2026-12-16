package service

import (
	"testing"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"
)

func TestSearchAndKeysAt(t *testing.T) {
	svc, ctx := contTestSvc(t)
	ck, err := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "search-old-zebra"})
	if err != nil {
		t.Fatal(err)
	}
	if ck.Key.State != pb.KeyState_KEY_STATE_ACTIVE {
		if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: ck.Key.KeyId, Reason: "setup"}); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().UTC()
	time.Sleep(20 * time.Millisecond)
	rec := signHash(t, svc, ctx, "", "quarterly-ledger-zebra.csv")
	time.Sleep(20 * time.Millisecond)
	mid := time.Now().UTC()
	nk, _ := svc.CreateKey(ctx, &pb.CreateKeyRequest{ParameterSet: pb.ParameterSet_ML_DSA_65, Label: "search-new-zebra", Pending: true})
	time.Sleep(20 * time.Millisecond)
	if _, err := svc.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: nk.Key.KeyId, OverlapSeconds: 3600, Reason: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC()

	// by file-name fragment, by who signed, by service, by key, by hash prefix: all find the same signature
	sha, _ := mldsa.HashFor(pb.HashAlgorithm_SHA2_512)
	digest := mldsa.DigestBytes(sha, []byte("quarterly-ledger-zebra.csv"))
	for _, q := range []string{"ledger-zebra", "tester trace-svc", rec.KeyId, "ledger zebra.csv", hexPrefix(digest, 10)} {
		r, err := svc.Search(ctx, q, nil, nil, 20)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range r.Signatures {
			found = found || h.ID == rec.SignatureId
		}
		if !found {
			t.Fatalf("query %q did not find the signature: %+v", q, r.Signatures)
		}
	}
	// wildcard characters are literal, never a way to match everything
	if r, _ := svc.Search(ctx, "%", nil, nil, 5); r.SignatureTotal > 0 {
		t.Fatalf("'%%' must not match everything, got %d", r.SignatureTotal)
	}
	// date ranges: found inside, not found outside
	if r, _ := svc.Search(ctx, "ledger-zebra", &before, &mid, 20); len(r.Signatures) != 1 {
		t.Fatalf("expected the signature inside the range, got %d", len(r.Signatures))
	}
	past := before.Add(-time.Hour)
	if r, _ := svc.Search(ctx, "ledger-zebra", &past, &past, 20); len(r.Signatures) != 0 || r.Hint == "" {
		t.Fatalf("expected nothing and a hint outside the range, got %d / %q", len(r.Signatures), r.Hint)
	}
	// keys by label, with usage; and by date of use
	r, _ := svc.Search(ctx, "search-old-zebra", nil, nil, 20)
	if len(r.Keys) != 1 {
		t.Fatalf("key by label: %+v", r.Keys)
	}
	if r, _ := svc.Search(ctx, "zebra", &before, &mid, 20); len(r.Keys) < 1 {
		t.Fatalf("old key was used inside the range: %+v", r.Keys)
	}

	// which key was in service when?
	at, err := svc.KeysAt(ctx, mid)
	if err != nil || at.Primary == nil || at.Primary.KeyID != ck.Key.KeyId {
		t.Fatalf("at mid: %v %+v", err, at)
	}
	at, _ = svc.KeysAt(ctx, after.Add(time.Millisecond))
	if at.Primary == nil || at.Primary.KeyID != nk.Key.KeyId {
		t.Fatalf("after rotation primary should be the new key: %+v", at)
	}
	foundOld := false
	for _, o := range at.Others {
		foundOld = foundOld || (o.KeyID == ck.Key.KeyId && o.Role == "overlap")
	}
	if !foundOld {
		t.Fatalf("old key should still be allowed (overlap): %+v", at)
	}
	if at, _ := svc.KeysAt(ctx, time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)); at.Primary != nil || at.Message == "" {
		t.Fatalf("before any key existed: %+v", at)
	}
}

func hexPrefix(b []byte, n int) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, n)
	for _, x := range b {
		out = append(out, d[x>>4], d[x&15])
		if len(out) >= n {
			break
		}
	}
	return string(out[:n])
}
