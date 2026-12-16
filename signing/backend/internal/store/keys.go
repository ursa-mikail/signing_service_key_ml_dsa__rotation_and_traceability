package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	pb "mldsasigner/gen/signer/v1"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func tsPB(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }
func nullTS(t sql.NullTime) *timestamppb.Timestamp {
	if !t.Valid {
		return nil
	}
	return timestamppb.New(t.Time)
}

// KeyRow is a key plus its wrapped seed (never leaves the service layer).
// Info.State is the RAW stored state; the service derives the *effective* state
// (e.g. RETIRING whose overlap window has ended is effectively RETIRED).
type KeyRow struct {
	Info    *pb.KeyInfo
	EncSeed []byte
}

const (
	lockKeys     = 727002
	settingPrime = "primary_key_id"
)

const keyCols = `k.key_id,k.label,k.parameter_set,k.public_key,k.fingerprint,k.enc_seed,k.state,k.created_at,k.created_by,k.retired_at,k.revoked_at,k.revoke_reason,
	k.signing_not_before,k.signing_not_after,k.supersedes,k.superseded_by,k.compromise_window_start,
	(SELECT count(*) FROM signatures s WHERE s.key_id=k.key_id)`

type rowScanner interface{ Scan(...any) error }
type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func scanKey(r rowScanner) (*KeyRow, error) {
	k := &pb.KeyInfo{}
	var ps, st int32
	var created time.Time
	var ret, rev, snb, sna, cws sql.NullTime
	var enc []byte
	if err := r.Scan(&k.KeyId, &k.Label, &ps, &k.PublicKey, &k.FingerprintSha256, &enc, &st, &created, &k.CreatedBy, &ret, &rev, &k.RevokeReason,
		&snb, &sna, &k.Supersedes, &k.SupersededBy, &cws, &k.SignatureCount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	k.ParameterSet, k.State = pb.ParameterSet(ps), pb.KeyState(st)
	k.CreatedAt, k.RetiredAt, k.RevokedAt = tsPB(created), nullTS(ret), nullTS(rev)
	k.SigningNotBefore, k.SigningNotAfter, k.CompromiseWindowStart = nullTS(snb), nullTS(sna), nullTS(cws)
	return &KeyRow{Info: k, EncSeed: enc}, nil
}

func (s *Store) GetKey(ctx context.Context, id string) (*KeyRow, error) {
	return scanKey(s.DB.QueryRowContext(ctx, `SELECT `+keyCols+` FROM keys k WHERE k.key_id=$1`, id))
}

func (s *Store) ListKeys(ctx context.Context) ([]*KeyRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+keyCols+` FROM keys k ORDER BY k.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*KeyRow
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ---- primary pointer + trust version -----------------------------------------------------

func (s *Store) Primary(ctx context.Context) (string, error) {
	return primaryTx(ctx, s.DB)
}

func primaryTx(ctx context.Context, q queryer) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=$1`, settingPrime).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func setPrimary(ctx context.Context, tx *sql.Tx, id string) error {
	if id == "" {
		_, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE k=$1`, settingPrime)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES($1,$2) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v`, settingPrime, id)
	return err
}

// bumpTrust must run in the same tx as any change that alters the published trust document.
func bumpTrust(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v int64
	err := tx.QueryRowContext(ctx, `UPDATE trust_state SET version=version+1, updated_at=now() WHERE id=1 RETURNING version`).Scan(&v)
	return v, err
}

func (s *Store) TrustState(ctx context.Context) (int64, time.Time, error) {
	var v int64
	var t time.Time
	err := s.DB.QueryRowContext(ctx, `SELECT version, updated_at FROM trust_state WHERE id=1`).Scan(&v, &t)
	return v, t, err
}

// ---- key creation ------------------------------------------------------------------------

// InsertKey stores a new key. If no primary exists (and !forcePending) the key becomes ACTIVE + primary
// immediately — first-run convenience. Otherwise it is PENDING: published, but it cannot sign until RotateKey.
func (s *Store) InsertKey(ctx context.Context, k *pb.KeyInfo, encSeed []byte, forcePending bool, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKeys); err != nil {
		return err
	}
	prim, err := primaryTx(ctx, tx)
	if err != nil {
		return err
	}
	k.State = pb.KeyState_KEY_STATE_PENDING
	var snb any
	if prim == "" && !forcePending {
		k.State = pb.KeyState_KEY_STATE_ACTIVE
		snb = k.CreatedAt.AsTime()
		k.SigningNotBefore = k.CreatedAt
		if err = setPrimary(ctx, tx, k.KeyId); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO keys(key_id,label,parameter_set,public_key,fingerprint,enc_seed,state,created_at,created_by,signing_not_before)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, k.KeyId, k.Label, int32(k.ParameterSet), k.PublicKey, k.FingerprintSha256, encSeed,
		int32(k.State), k.CreatedAt.AsTime(), k.CreatedBy, snb)
	if err != nil {
		return err
	}
	v, err := bumpTrust(ctx, tx)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO key_lifecycle(key_id,published_trust_version,published_at) VALUES($1,$2,$3)`, k.KeyId, v, k.CreatedAt.AsTime()); err != nil {
		return err
	}
	audit.Details["state"], audit.Details["is_primary"], audit.Details["trust_version"] = k.State.String(), k.State == pb.KeyState_KEY_STATE_ACTIVE, v
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- rotation ----------------------------------------------------------------------------

// Rotate promotes a PENDING key to ACTIVE/primary and moves the previous primary to RETIRING with an
// overlap window (it may keep signing until signing_not_after, then becomes RETIRED). One transaction:
// there is never a moment without a primary, and the trust version is bumped exactly once.
func (s *Store) Rotate(ctx context.Context, newID string, overlap, minLead time.Duration, force bool, audit AuditInput) (oldID string, version int64, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKeys); err != nil {
		return "", 0, err
	}
	var st int32
	var created time.Time
	if err = tx.QueryRowContext(ctx, `SELECT state, created_at FROM keys WHERE key_id=$1 FOR UPDATE`, newID).Scan(&st, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, ErrNotFound
		}
		return "", 0, err
	}
	if pb.KeyState(st) != pb.KeyState_KEY_STATE_PENDING {
		return "", 0, fmt.Errorf("only a PENDING key can be promoted (this one is %s). Create the next key with pending=true first", pb.KeyState(st))
	}
	oldID, err = primaryTx(ctx, tx)
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if age := now.Sub(created); !force && oldID != "" && minLead > 0 && age < minLead {
		return "", 0, fmt.Errorf("key %s was published only %s ago; verifiers need at least %s to learn it before it signs (MIN_PUBLISH_LEAD_SECONDS). Wait %s, or use the emergency override",
			newID, age.Round(time.Second), minLead, (minLead - age).Round(time.Second))
	}
	if force && minLead > 0 && now.Sub(created) < minLead {
		audit.Details["lead_time_overridden"] = true
	}
	if oldID != "" {
		if _, err = tx.ExecContext(ctx, `UPDATE keys SET state=$2, signing_not_after=$3, superseded_by=$4 WHERE key_id=$1`,
			oldID, int32(pb.KeyState_KEY_STATE_RETIRING), now.Add(overlap), newID); err != nil {
			return "", 0, err
		}
		note, _ := audit.Details["reason"].(string)
		if _, err = tx.ExecContext(ctx, `UPDATE key_lifecycle SET end_reason='rotated', end_note=$2 WHERE key_id=$1 AND end_reason=''`, oldID, note); err != nil {
			return "", 0, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE keys SET state=$2, signing_not_before=$3, supersedes=$4 WHERE key_id=$1`,
		newID, int32(pb.KeyState_KEY_STATE_ACTIVE), now, oldID); err != nil {
		return "", 0, err
	}
	if err = setPrimary(ctx, tx, newID); err != nil {
		return "", 0, err
	}
	if version, err = bumpTrust(ctx, tx); err != nil {
		return "", 0, err
	}
	audit.Details["previous_primary"], audit.Details["overlap_seconds"], audit.Details["trust_version"] = oldID, int64(overlap.Seconds()), version
	audit.Details["old_signing_not_after"] = now.Add(overlap).Format(time.RFC3339)
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return "", 0, err
	}
	return oldID, version, tx.Commit()
}

// ---- retire / revoke ---------------------------------------------------------------------

// SetKeyState retires or revokes. Retiring/revoking the primary clears the primary pointer: the operator
// must then RotateKey (a loud failure beats silently signing with a distrusted key).
func (s *Store) SetKeyState(ctx context.Context, id string, st pb.KeyState, reason string, compromise *time.Time, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKeys); err != nil {
		return err
	}
	var cur int32
	if err := tx.QueryRowContext(ctx, `SELECT state FROM keys WHERE key_id=$1 FOR UPDATE`, id).Scan(&cur); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	c := pb.KeyState(cur)
	if c == pb.KeyState_KEY_STATE_REVOKED || c == st || (c == pb.KeyState_KEY_STATE_RETIRED && st == pb.KeyState_KEY_STATE_RETIRED) {
		return errors.New("key is already " + c.String())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	switch st {
	case pb.KeyState_KEY_STATE_RETIRED:
		_, err = tx.ExecContext(ctx, `UPDATE keys SET state=$2, retired_at=$3, signing_not_after=LEAST(COALESCE(signing_not_after,$3),$3) WHERE key_id=$1`, id, int32(st), now)
	case pb.KeyState_KEY_STATE_REVOKED:
		_, err = tx.ExecContext(ctx, `UPDATE keys SET state=$2, revoked_at=$3, revoke_reason=$4, signing_not_after=LEAST(COALESCE(signing_not_after,$3),$3), compromise_window_start=$5 WHERE key_id=$1`, id, int32(st), now, reason, compromise)
	default:
		return errors.New("state must be RETIRED or REVOKED")
	}
	if err != nil {
		return err
	}
	endReason := map[pb.KeyState]string{pb.KeyState_KEY_STATE_RETIRED: "retired", pb.KeyState_KEY_STATE_REVOKED: "revoked"}[st]
	if _, err = tx.ExecContext(ctx, `UPDATE key_lifecycle SET end_reason=$2, end_note=$3 WHERE key_id=$1 AND (end_reason='' OR $2='revoked')`, id, endReason, reason); err != nil {
		return err
	}
	prim, err := primaryTx(ctx, tx)
	if err != nil {
		return err
	}
	wasPrimary := prim == id
	if wasPrimary {
		if err = setPrimary(ctx, tx, ""); err != nil {
			return err
		}
	}
	v, err := bumpTrust(ctx, tx)
	if err != nil {
		return err
	}
	audit.Details["was_primary"], audit.Details["trust_version"] = wasPrimary, v
	if wasPrimary {
		audit.Details["note"] = "primary cleared: promote a PENDING key with RotateKey to resume signing"
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- trust root --------------------------------------------------------------------------

type TrustRoot struct {
	ParameterSet pb.ParameterSet
	PublicKey    []byte
	Fingerprint  string
	EncSeed      []byte
}

func (s *Store) GetTrustRoot(ctx context.Context) (*TrustRoot, error) {
	var r TrustRoot
	var ps int32
	err := s.DB.QueryRowContext(ctx, `SELECT parameter_set,public_key,fingerprint,enc_seed FROM trust_root WHERE id=1`).Scan(&ps, &r.PublicKey, &r.Fingerprint, &r.EncSeed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	r.ParameterSet = pb.ParameterSet(ps)
	return &r, err
}

func (s *Store) InsertTrustRoot(ctx context.Context, r *TrustRoot, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO trust_root(id,parameter_set,public_key,fingerprint,enc_seed,created_at) VALUES(1,$1,$2,$3,$4,now()) ON CONFLICT DO NOTHING`,
		int32(r.ParameterSet), r.PublicKey, r.Fingerprint, r.EncSeed)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // another replica won the race
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}
