package store

import (
	"context"

	pb "mldsasigner/gen/signer/v1"
)

// Cheap aggregate queries used by the metrics collector (cached; see metrics.DBCollector).

func (s *Store) AuditCountsByAction(ctx context.Context) (map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT action, count(*) FROM audit_events GROUP BY action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var a string
		var n int64
		if err := rows.Scan(&a, &n); err != nil {
			return nil, err
		}
		out[a] = n
	}
	return out, rows.Err()
}

func (s *Store) AuditHeadSeq(ctx context.Context) (int64, error) {
	var n int64
	err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(max(seq),0) FROM audit_events`).Scan(&n)
	return n, err
}

func (s *Store) SignatureCountsByMode(ctx context.Context) (map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT mode, count(*) FROM signatures GROUP BY mode`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var m int32
		var n int64
		if err := rows.Scan(&m, &n); err != nil {
			return nil, err
		}
		out[pb.SigningMode(m).String()[len("SIGNING_MODE_"):]] = n
	}
	return out, rows.Err()
}

func (s *Store) SignatureCountForKey(ctx context.Context, keyID string) (int64, error) {
	var n int64
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM signatures WHERE key_id=$1`, keyID).Scan(&n)
	return n, err
}
