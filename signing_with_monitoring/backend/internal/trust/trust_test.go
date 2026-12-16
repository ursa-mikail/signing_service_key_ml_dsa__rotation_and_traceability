package trust

import (
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"
)

func ts(t time.Time) *time.Time { return &t }

func TestBundleSigningAndRules(t *testing.T) {
	p, _ := mldsa.ParamsFor(pb.ParameterSet_ML_DSA_65)
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	pk, _ := p.PublicKeyFromSeed(seed)
	rootPEM, _ := p.SPKIPEM(pk)
	now := time.Now().UTC()
	cut := now.Add(-48 * time.Hour)
	b := Bundle{Schema: Schema, TrustVersion: 7, Environment: "non-production", UpdatedAt: now, ExpiresAt: now.Add(24 * time.Hour), PrimaryKeyID: "k2",
		Defaults: Defaults{Context: "ctx/np", AllowedPrehash: []string{"SHA2_512", "SHA3_512"}},
		Keys: []Key{
			{KeyID: "k1", State: "retired", SigningNotBefore: ts(now.Add(-90 * 24 * time.Hour)), SigningNotAfter: ts(cut)},
			{KeyID: "k2", State: "active", SigningNotBefore: ts(cut)},
			{KeyID: "k3", State: "pending"},
			{KeyID: "kx", State: "revoked", SigningNotBefore: ts(now.Add(-90 * 24 * time.Hour)), CompromiseWindowBeg: ts(now.Add(-72 * time.Hour)), RevocationReason: "leak"},
		}}
	raw, _ := json.Marshal(b)
	sig, _ := p.SignPure(seed, raw, []byte(Context), true)

	if _, err := VerifyBundle(raw, sig, rootPEM, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(append(raw[:len(raw)-1:len(raw)-1], ' ', '}'), sig, rootPEM, now, 0); err == nil {
		t.Fatal("tampered document accepted")
	}
	if _, err := VerifyBundle(raw, sig, rootPEM, now, 8); err == nil {
		t.Fatal("rollback not detected")
	}
	if _, err := VerifyBundle(raw, sig, rootPEM, now.Add(48*time.Hour), 0); err == nil {
		t.Fatal("expired document accepted")
	}

	got, _ := VerifyBundle(raw, sig, rootPEM, now, 7)
	old := now.Add(-60 * 24 * time.Hour)
	cases := []struct {
		name   string
		d      Decision
		expect bool
	}{
		{"old key, signed in its window", got.Check("k1", old, "SHA2_512", "ctx/np", true), true},
		{"old key, signed after its window", got.Check("k1", now, "SHA2_512", "ctx/np", true), false},
		{"primary now", got.Check("k2", now, "SHA3_512", "ctx/np", true), true},
		{"pending key", got.Check("k3", now, "SHA2_512", "ctx/np", true), false},
		{"unknown key", got.Check("zz", now, "SHA2_512", "ctx/np", true), false},
		{"weak prehash", got.Check("k2", now, "SHA2_256", "ctx/np", true), false},
		{"wrong context", got.Check("k2", now, "SHA2_512", "ctx/prod", true), false},
		{"revoked, before compromise window", got.Check("kx", now.Add(-80*24*time.Hour), "SHA2_512", "ctx/np", true), true},
		{"revoked, inside compromise window", got.Check("kx", now.Add(-24*time.Hour), "SHA2_512", "ctx/np", true), false},
	}
	for _, c := range cases {
		if c.d.Allowed != c.expect {
			t.Errorf("%s: allowed=%v want %v\n%s", c.name, c.d.Allowed, c.expect, c.d)
		}
	}
}

func TestContinuityAcrossVersions(t *testing.T) {
	now := time.Now().UTC()
	pk := "PK"
	base := func() *Bundle {
		return &Bundle{Schema: Schema, TrustVersion: 5, Environment: "np", Keys: []Key{
			{KeyID: "k1", PublicKeyB64URL: pk, State: "retiring", SigningNotBefore: ts(now.Add(-48 * time.Hour)), SigningNotAfter: ts(now.Add(time.Hour))},
			{KeyID: "k2", PublicKeyB64URL: pk, State: "active", SigningNotBefore: ts(now.Add(-time.Hour))},
			{KeyID: "kr", PublicKeyB64URL: pk, State: "revoked", CompromiseWindowBeg: ts(now.Add(-24 * time.Hour))},
		}}
	}
	next := func(f func(b *Bundle)) *Bundle { b := base(); b.TrustVersion = 6; f(b); return b }
	cases := []struct {
		name string
		n    *Bundle
		ok   bool
	}{
		{"normal advance", next(func(b *Bundle) { b.Keys[0].State = "retired" }), true},
		{"new pending key added", next(func(b *Bundle) { b.Keys = append(b.Keys, Key{KeyID: "k3", State: "pending"}) }), true},
		{"signing window shortened", next(func(b *Bundle) { b.Keys[0].SigningNotAfter = ts(now) }), true},
		{"version down", func() *Bundle { b := base(); b.TrustVersion = 4; return b }(), false},
		{"key deleted", next(func(b *Bundle) { b.Keys = b.Keys[1:] }), false},
		{"revoked entry deleted", next(func(b *Bundle) { b.Keys = b.Keys[:2] }), false},
		{"revocation reverted", next(func(b *Bundle) { b.Keys[2].State = "retired" }), false},
		{"compromise window moved later", next(func(b *Bundle) { b.Keys[2].CompromiseWindowBeg = ts(now) }), false},
		{"retired key reopened for signing", next(func(b *Bundle) { b.Keys[0].SigningNotAfter = ts(now.Add(72 * time.Hour)) }), false},
		{"public key swapped", next(func(b *Bundle) { b.Keys[1].PublicKeyB64URL = "EVIL" }), false},
	}
	for _, c := range cases {
		got := CheckContinuity(base(), c.n)
		if got.OK() != c.ok {
			t.Errorf("%s: ok=%v want %v (%v)", c.name, got.OK(), c.ok, got.Violations)
		}
	}
	if w := CheckContinuity(base(), next(func(b *Bundle) { b.Keys[1].VerifyNotAfter = ts(now) })); !w.OK() || len(w.Warnings) == 0 {
		t.Error("setting verify_not_after must warn but not violate")
	}
}
