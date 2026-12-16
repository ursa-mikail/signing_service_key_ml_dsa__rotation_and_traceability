package store

import (
	"context"
	"database/sql"
	"time"

	pb "mldsasigner/gen/signer/v1"
)

// Rotation is the single-row rotation policy + runtime state.
type Rotation struct {
	Mode            string
	IntervalSeconds int64
	OverlapSeconds  int64
	ParameterSet    pb.ParameterSet
	KeyPrefix       string
	Halted          bool
	HaltedBy        string
	HaltedReason    string
	HaltedAt        *time.Time
	NextRotationAt  *time.Time
	LastRotationAt  *time.Time
}

func nt(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	x := t.Time.UTC()
	return &x
}

const rotCols = `mode,interval_seconds,overlap_seconds,parameter_set,key_prefix,halted,halted_by,halted_reason,halted_at,next_rotation_at,last_rotation_at`

func scanRot(r rowScanner) (*Rotation, error) {
	var x Rotation
	var ps int32
	var ha, na, la sql.NullTime
	if err := r.Scan(&x.Mode, &x.IntervalSeconds, &x.OverlapSeconds, &ps, &x.KeyPrefix, &x.Halted, &x.HaltedBy, &x.HaltedReason, &ha, &na, &la); err != nil {
		return nil, err
	}
	x.ParameterSet, x.HaltedAt, x.NextRotationAt, x.LastRotationAt = pb.ParameterSet(ps), nt(ha), nt(na), nt(la)
	return &x, nil
}

func (s *Store) GetRotation(ctx context.Context) (*Rotation, error) {
	return scanRot(s.DB.QueryRowContext(ctx, `SELECT `+rotCols+` FROM rotation_policy WHERE id=1`))
}

// SetRotationPolicy replaces the policy. Switching to auto schedules the first rotation interval from now.
func (s *Store) SetRotationPolicy(ctx context.Context, mode string, interval, overlap int64, ps pb.ParameterSet, prefix, by string, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var next any
	if mode == "auto" {
		next = time.Now().UTC().Add(time.Duration(interval) * time.Second)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE rotation_policy SET mode=$1, interval_seconds=$2, overlap_seconds=$3, parameter_set=$4, key_prefix=$5,
		next_rotation_at=$6, updated_at=now(), updated_by=$7 WHERE id=1`, mode, interval, overlap, int32(ps), prefix, next, by); err != nil {
		return err
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// SetHalted halts or resumes ALL rotation. Resuming an auto policy restarts the interval clock.
func (s *Store) SetHalted(ctx context.Context, halted bool, by, reason string, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if halted {
		_, err = tx.ExecContext(ctx, `UPDATE rotation_policy SET halted=true, halted_by=$1, halted_reason=$2, halted_at=now(), next_rotation_at=NULL, updated_at=now(), updated_by=$1 WHERE id=1`, by, reason)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE rotation_policy SET halted=false, halted_by='', halted_reason='', halted_at=NULL,
			next_rotation_at=CASE WHEN mode='auto' THEN now() + make_interval(secs => interval_seconds) END, updated_at=now(), updated_by=$1 WHERE id=1`, by)
	}
	if err != nil {
		return err
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkRotated records a rotation (manual or automatic) and restarts the interval clock.
func (s *Store) MarkRotated(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE rotation_policy SET last_rotation_at=now(),
		next_rotation_at=CASE WHEN mode='auto' AND NOT halted THEN now() + make_interval(secs => interval_seconds) END WHERE id=1`)
	return err
}

// ClaimDue atomically claims a due automatic rotation: exactly one caller wins, even with several replicas.
// The next rotation is pre-scheduled so a crash cannot cause a rotation storm.
func (s *Store) ClaimDue(ctx context.Context) (*Rotation, bool, error) {
	row := s.DB.QueryRowContext(ctx, `UPDATE rotation_policy SET next_rotation_at = now() + make_interval(secs => interval_seconds)
		WHERE id=1 AND mode='auto' AND NOT halted AND next_rotation_at IS NOT NULL AND next_rotation_at <= now() RETURNING `+rotCols)
	r, err := scanRot(row)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	return r, err == nil, err
}

// OldestPending returns the id of the longest-waiting PENDING key ("" if none).
func (s *Store) OldestPending(ctx context.Context) (string, error) {
	var id string
	err := s.DB.QueryRowContext(ctx, `SELECT key_id FROM keys WHERE state=$1 ORDER BY created_at ASC LIMIT 1`, int32(pb.KeyState_KEY_STATE_PENDING)).Scan(&id)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return id, err
}

func (s *Store) PendingCount(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM keys WHERE state=$1`, int32(pb.KeyState_KEY_STATE_PENDING)).Scan(&n)
	return n, err
}

// StateCounts returns counts by EFFECTIVE state (a RETIRING key past its window counts as RETIRED).
func (s *Store) StateCounts(ctx context.Context) (map[string]int64, int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT CASE WHEN state=5 AND signing_not_after IS NOT NULL AND signing_not_after <= now() THEN 2 ELSE state END AS s, count(*)
		FROM keys GROUP BY s`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, total := map[string]int64{}, int64(0)
	for rows.Next() {
		var st int32
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			return nil, 0, err
		}
		out[pb.KeyState(st).String()[len("KEY_STATE_"):]] = n
		total += n
	}
	return out, total, rows.Err()
}

// ListKeysRecent returns the newest `limit` keys (0 = all), newest first. light=true skips the large columns.
func (s *Store) ListKeysRecent(ctx context.Context, limit int, light bool) ([]*KeyRow, error) {
	cols := keyCols
	if light {
		cols = `k.key_id,k.label,k.parameter_set,''::bytea,k.fingerprint,''::bytea,k.state,k.created_at,k.created_by,k.retired_at,k.revoked_at,k.revoke_reason,
	k.signing_not_before,k.signing_not_after,k.supersedes,k.superseded_by,k.compromise_window_start,
	(SELECT count(*) FROM signatures s WHERE s.key_id=k.key_id)`
	}
	q := `SELECT ` + cols + ` FROM keys k ORDER BY k.created_at DESC`
	args := []any{}
	if limit > 0 {
		q += ` LIMIT $1`
		args = append(args, limit)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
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
