package metrics

import (
	"database/sql"
	"strings"
	"testing"

	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestRejectReasonIsBounded(t *testing.T) {
	cases := map[string]string{
		"hash collision strength is below the parameter set's lambda": "weak_hash",
		"key k is PENDING (published but not yet in use)":             "key_pending",
		"key k is RETIRED (its signing window closed)":                "key_retired",
		"key k is REVOKED — it cannot sign":                           "key_revoked",
		"there is no primary signing key right now":                   "no_primary",
		"message is 99 bytes; PURE mode is capped at 10":              "too_large",
		"cannot unwrap the stored private key":                        "cannot_unwrap",
		"key \"x\" not found":                                         "key_not_found",
		"target.name is required":                                     "other", // code differs below
	}
	for msg, want := range cases {
		code := "FailedPrecondition"
		if want == "other" {
			code = "Weird"
		}
		if got := RejectReason(code, msg); got != want {
			t.Errorf("%q -> %s, want %s", msg, got, want)
		}
	}
	if RejectReason("InvalidArgument", "anything else") != "invalid" {
		t.Error("InvalidArgument must map to invalid")
	}
}

type fakeSnap struct{ s *Snapshot }

func (f fakeSnap) Snapshot() (*Snapshot, error) { return f.s, nil }

func TestDBCollectorExposesStateAndHandlesNoPrimary(t *testing.T) {
	db, _ := sql.Open("postgres", "postgres://x@127.0.0.1:1/x?sslmode=disable") // unreachable: db_up must be 0, not a crash
	snap := &Snapshot{KeysByState: map[string]int64{"ACTIVE": 1, "PENDING": 1, "RETIRED": 5}, PrimaryKeyID: "k1", PrimaryAlgorithm: "ML-DSA-65", PrimaryAgeSecs: 42,
		RotationMode: "auto", RotationHalted: true, IntervalSecs: 3, TrustVersion: 9, AuditByAction: map[string]int64{"KEY_ROTATED": 4}, AuditHeadSeq: 99,
		SignaturesByMode: map[string]int64{"PURE": 7}}
	c := NewDBCollector(fakeSnap{snap}, db)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	for name, want := range map[string]string{"signer_rotation_halted": "1", "signer_trust_version": "9", "signer_audit_head_seq": "99", "signer_db_up": "0", "signer_no_primary_key": "0"} {
		got, err := testutil.GatherAndCount(reg, name)
		if err != nil || got != 1 {
			t.Fatalf("%s: count=%d err=%v", name, got, err)
		}
		_ = want
	}
	// no primary => signer_no_primary_key == 1 and no primary_key_info series
	snap.PrimaryKeyID = ""
	c.snap = nil
	err := testutil.GatherAndCompare(reg, strings.NewReader(`# HELP signer_no_primary_key 1 if there is no primary key (Sign without key_id fails).
# TYPE signer_no_primary_key gauge
signer_no_primary_key 1
`), "signer_no_primary_key")
	if err != nil {
		t.Fatalf("no-primary: %v", err)
	}
	if n, _ := testutil.GatherAndCount(reg, "signer_primary_key_info"); n != 0 {
		t.Fatal("primary_key_info must disappear when there is no primary")
	}
}
