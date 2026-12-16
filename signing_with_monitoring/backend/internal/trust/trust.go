// Package trust defines the signed trust document (signing-<env>.json) and the rules a VERIFIER applies to it.
//
// The document lists every key ever published, with a state and time windows, so that:
//   - rotation is overlap-based (verifiers learn the new key BEFORE it signs; old signatures stay valid),
//   - revocation can distrust only signatures made inside a compromise window,
//   - rollback (serving an old file that pre-dates a revocation) is detectable via trust_version.
package trust

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"mldsasigner/internal/mldsa"
)

const (
	Schema  = "signing-trust/v1"
	Context = "signing-trust/v1" // FIPS 204 context used when the trust root signs the document
)

type Defaults struct {
	Mode           string   `json:"mode"`
	Prehash        string   `json:"prehash"`
	Context        string   `json:"context"`
	AllowedPrehash []string `json:"allowed_prehash"`
}

type Key struct {
	KeyID               string     `json:"key_id"`
	Algorithm           string     `json:"algorithm"`
	AlgorithmOID        string     `json:"algorithm_oid"`
	PublicKeyB64URL     string     `json:"public_key_b64url"`
	FingerprintSHA256   string     `json:"fingerprint_sha256"`
	State               string     `json:"state"` // pending | active | retiring | retired | revoked
	SigningEnabled      bool       `json:"signing_enabled"`
	SigningNotBefore    *time.Time `json:"signing_not_before"`
	SigningNotAfter     *time.Time `json:"signing_not_after"`
	VerifyNotAfter      *time.Time `json:"verify_not_after"`
	Supersedes          string     `json:"supersedes,omitempty"`
	SupersededBy        string     `json:"superseded_by,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CompromiseWindowBeg *time.Time `json:"compromise_window_start,omitempty"`
	RevocationReason    string     `json:"revocation_reason,omitempty"`
	Comment             string     `json:"comment,omitempty"`
}

type Bundle struct {
	Schema       string    `json:"schema"`
	TrustVersion int64     `json:"trust_version"`
	Environment  string    `json:"environment"`
	UpdatedAt    time.Time `json:"updated_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	PrimaryKeyID string    `json:"primary_key_id"`
	Defaults     Defaults  `json:"defaults"`
	Keys         []Key     `json:"keys"`
}

func (b *Bundle) Find(id string) *Key {
	for i := range b.Keys {
		if b.Keys[i].KeyID == id {
			return &b.Keys[i]
		}
	}
	return nil
}

// VerifyBundle checks the trust root's detached signature over the EXACT bytes, then schema, expiry and rollback.
// minVersion is the highest trust_version you have previously accepted (0 if first use).
func VerifyBundle(raw, sig []byte, rootPEM string, now time.Time, minVersion int64) (*Bundle, error) {
	p, pk, err := mldsa.ParseSPKIPEM(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("trust root key: %w", err)
	}
	if !p.VerifyPure(pk, raw, []byte(Context), sig) {
		return nil, fmt.Errorf("trust document signature is INVALID for the pinned root key — do not use this file")
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("bad trust document: %w", err)
	}
	if b.Schema != Schema {
		return nil, fmt.Errorf("unknown schema %q", b.Schema)
	}
	if now.After(b.ExpiresAt) {
		return nil, fmt.Errorf("trust document EXPIRED at %s — fetch a fresh one (fail closed)", b.ExpiresAt.Format(time.RFC3339))
	}
	if b.TrustVersion < minVersion {
		return nil, fmt.Errorf("ROLLBACK: trust_version %d is lower than the %d you already accepted", b.TrustVersion, minVersion)
	}
	return &b, nil
}

type Decision struct {
	Allowed  bool
	Reasons  []string // why it was refused
	Warnings []string
}

// Check applies the verifier rules to one signature. signedAt is when the signature was made
// (from the signature record / transparency log). prehash is the enum name ("SHA2_512") or "" for pure.
func (b *Bundle) Check(keyID string, signedAt time.Time, prehash, context string, requireContext bool) Decision {
	d := Decision{Allowed: true}
	deny := func(f string, a ...any) { d.Allowed = false; d.Reasons = append(d.Reasons, fmt.Sprintf(f, a...)) }
	k := b.Find(keyID)
	if k == nil {
		deny("key %q is not in the trust document (fetch a newer one once, then reject)", keyID)
		return d
	}
	if k.State == "pending" {
		deny("key %q is only PENDING: it was published for pre-distribution and must not have signed anything yet", keyID)
	}
	if k.SigningNotBefore != nil && signedAt.Before(*k.SigningNotBefore) {
		deny("signed %s, before the key's signing window opened (%s)", signedAt.Format(time.RFC3339), k.SigningNotBefore.Format(time.RFC3339))
	}
	if k.SigningNotAfter != nil && signedAt.After(*k.SigningNotAfter) {
		deny("signed %s, after the key's signing window closed (%s)", signedAt.Format(time.RFC3339), k.SigningNotAfter.Format(time.RFC3339))
	}
	if k.VerifyNotAfter != nil && time.Now().After(*k.VerifyNotAfter) {
		deny("key is past verify_not_after (%s)", k.VerifyNotAfter.Format(time.RFC3339))
	}
	switch k.State {
	case "revoked":
		if k.CompromiseWindowBeg == nil {
			deny("key was REVOKED (%s) with no compromise window: all of its signatures are distrusted", k.RevocationReason)
		} else if !signedAt.Before(*k.CompromiseWindowBeg) {
			deny("key was REVOKED (%s) and this signature is inside the compromise window (starts %s)", k.RevocationReason, k.CompromiseWindowBeg.Format(time.RFC3339))
		} else {
			d.Warnings = append(d.Warnings, "key was revoked later, but this signature pre-dates the compromise window")
		}
	case "retiring":
		d.Warnings = append(d.Warnings, fmt.Sprintf("key is RETIRING; the primary is now %s", b.PrimaryKeyID))
	case "retired":
		d.Warnings = append(d.Warnings, "key is RETIRED (verify-only)")
	}
	if prehash != "" {
		ok := false
		for _, a := range b.Defaults.AllowedPrehash {
			ok = ok || a == prehash
		}
		if !ok {
			deny("pre-hash %s is not in allowed_prehash %v", prehash, b.Defaults.AllowedPrehash)
		}
	}
	if requireContext && b.Defaults.Context != "" && context != b.Defaults.Context {
		deny("context %q differs from the required %q (replay across environments?)", context, b.Defaults.Context)
	}
	return d
}

func (d Decision) String() string {
	var sb strings.Builder
	if d.Allowed {
		sb.WriteString("TRUSTED")
	} else {
		sb.WriteString("NOT TRUSTED")
	}
	for _, r := range d.Reasons {
		sb.WriteString("\n  ✘ " + r)
	}
	for _, w := range d.Warnings {
		sb.WriteString("\n  ! " + w)
	}
	return sb.String()
}

// Continuity is the result of comparing a newly fetched bundle with the last one a verifier trusted.
type Continuity struct {
	Violations []string // the new bundle must be REJECTED
	Warnings   []string // allowed, but dangerous to old artifacts
}

func (c Continuity) OK() bool { return len(c.Violations) == 0 }

// CheckContinuity enforces "state is additive, not destructive" across bundle versions:
//   - trust_version never goes down,
//   - no key may disappear (an unknown key and a revoked key must stay distinguishable),
//   - revocation is permanent and its compromise window may not move later,
//   - a signing window may shrink (retire early) but never reopen or be extended,
//   - signing_not_before is never rewritten.
//
// Shortening verify_not_after is allowed but warned about: artifacts signed by that key stop verifying.
func CheckContinuity(prev, next *Bundle) Continuity {
	var c Continuity
	v := func(f string, a ...any) { c.Violations = append(c.Violations, fmt.Sprintf(f, a...)) }
	w := func(f string, a ...any) { c.Warnings = append(c.Warnings, fmt.Sprintf(f, a...)) }
	if next.TrustVersion < prev.TrustVersion {
		v("trust_version went DOWN (%d → %d): rollback", prev.TrustVersion, next.TrustVersion)
	}
	if next.Environment != prev.Environment {
		v("environment changed (%q → %q): this is a different trust domain", prev.Environment, next.Environment)
	}
	for _, pk := range prev.Keys {
		nk := next.Find(pk.KeyID)
		if nk == nil {
			v("key %s was DELETED from the bundle: its signatures would now fail as 'unknown key'", pk.KeyID)
			continue
		}
		if pk.PublicKeyB64URL != nk.PublicKeyB64URL {
			v("key %s: public key CHANGED under the same key_id", pk.KeyID)
		}
		if pk.State == "revoked" {
			if nk.State != "revoked" {
				v("key %s: revocation was REVERTED (%s → %s)", pk.KeyID, pk.State, nk.State)
				continue
			}
			if pk.CompromiseWindowBeg != nil && (nk.CompromiseWindowBeg == nil || nk.CompromiseWindowBeg.After(*pk.CompromiseWindowBeg)) {
				v("key %s: compromise window moved LATER, which would re-trust suspect signatures", pk.KeyID)
			}
			if pk.CompromiseWindowBeg == nil && nk.CompromiseWindowBeg != nil {
				w("key %s: a compromise window was added; signatures before it become trusted again", pk.KeyID)
			}
		}
		if pk.SigningNotBefore != nil && (nk.SigningNotBefore == nil || !nk.SigningNotBefore.Equal(*pk.SigningNotBefore)) {
			v("key %s: signing_not_before was rewritten", pk.KeyID)
		}
		if pk.SigningNotAfter != nil && (nk.SigningNotAfter == nil || nk.SigningNotAfter.After(*pk.SigningNotAfter)) {
			v("key %s: signing window was EXTENDED/reopened (closed at %s)", pk.KeyID, pk.SigningNotAfter.Format(time.RFC3339))
		}
		if pk.VerifyNotAfter == nil && nk.VerifyNotAfter != nil {
			w("key %s: verify_not_after was set to %s — old artifacts signed by it stop verifying after that", pk.KeyID, nk.VerifyNotAfter.Format(time.RFC3339))
		} else if pk.VerifyNotAfter != nil && nk.VerifyNotAfter != nil && nk.VerifyNotAfter.Before(*pk.VerifyNotAfter) {
			w("key %s: verify_not_after moved EARLIER", pk.KeyID)
		}
	}
	return c
}
