// Package store is the Postgres persistence layer: keys, signatures, and the
// hash-chained, append-only audit log.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	pb "mldsasigner/gen/signer/v1"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var ErrNotFound = errors.New("not found")

type Store struct{ DB *sql.DB }

// Open connects (with retry — Postgres may still be starting) and migrates.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if err = db.PingContext(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("postgres not reachable: %w", err)
		}
		log.Printf("waiting for postgres: %v", err)
		time.Sleep(time.Second)
	}
	s := &Store{DB: db}
	return s, s.migrate(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(727000)`); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	ents, _ := migrationsFS.ReadDir("migrations")
	names := []string{}
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		var x string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE name=$1`, n).Scan(&x); err == nil {
			continue
		}
		b, _ := migrationsFS.ReadFile("migrations/" + n)
		if _, err := tx.ExecContext(ctx, string(b)); err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name) VALUES($1)`, n); err != nil {
			return err
		}
		log.Printf("applied migration %s", n)
	}
	return tx.Commit()
}

// ------------------------------------------------------------------ audit --

type AuditInput struct {
	Actor, Action, SubjectType, SubjectID, ClientAddr string
	Details                                           map[string]any
}

var genesis = make([]byte, 32)

func canonicalAudit(prev []byte, seq int64, ts time.Time, eventID, actor, action, st, sid, details, addr string) []byte {
	h := sha256.New()
	h.Write([]byte("mldsa-signer/audit/v1\n"))
	put := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	var n [8]byte
	put(prev)
	binary.BigEndian.PutUint64(n[:], uint64(seq))
	put(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(ts.UnixMicro()))
	put(n[:])
	for _, s := range []string{eventID, actor, action, st, sid, details, addr} {
		put([]byte(s))
	}
	return h.Sum(nil)
}

// AppendAudit appends one event inside tx. Serialised by an advisory lock so the
// chain is strictly linear even with concurrent signers.
func (s *Store) AppendAudit(ctx context.Context, tx *sql.Tx, in AuditInput) (int64, error) {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(727001)`); err != nil {
		return 0, err
	}
	prev, seq := genesis, int64(0)
	err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	seq++
	ts := time.Now().UTC().Truncate(time.Microsecond)
	if in.Details == nil {
		in.Details = map[string]any{}
	}
	dj, _ := json.Marshal(in.Details) // map keys are sorted => deterministic
	id := uuid.NewString()
	h := canonicalAudit(prev, seq, ts, id, in.Actor, in.Action, in.SubjectType, in.SubjectID, string(dj), in.ClientAddr)
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,ts,actor,action,subject_type,subject_id,details,client_addr,prev_hash,hash)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, seq, id, ts, in.Actor, in.Action, in.SubjectType, in.SubjectID, string(dj), in.ClientAddr, prev, h)
	return seq, err
}

// Audit is a convenience for a standalone single-event transaction.
func (s *Store) Audit(ctx context.Context, in AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.AppendAudit(ctx, tx, in); err != nil {
		return err
	}
	return tx.Commit()
}

func scanAudit(rows *sql.Rows) (*pb.AuditEvent, error) {
	var e pb.AuditEvent
	var ts time.Time
	var prev, h []byte
	if err := rows.Scan(&e.Seq, &e.EventId, &ts, &e.Actor, &e.Action, &e.SubjectType, &e.SubjectId, &e.DetailsJson, &e.ClientAddr, &prev, &h); err != nil {
		return nil, err
	}
	e.Time = tsPB(ts)
	e.PrevHash, e.Hash = hex.EncodeToString(prev), hex.EncodeToString(h)
	return &e, nil
}

func (s *Store) ListAudit(ctx context.Context, r *pb.ListAuditEventsRequest) ([]*pb.AuditEvent, error) {
	lim := int(r.Limit)
	if lim <= 0 || lim > 1000 {
		lim = 100
	}
	before := r.BeforeSeq
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT seq,event_id,ts,actor,action,subject_type,subject_id,details,client_addr,prev_hash,hash
		FROM audit_events WHERE seq<$1 AND ($2='' OR action=$2) AND ($3='' OR actor=$3) AND ($4='' OR subject_id=$4)
		ORDER BY seq DESC LIMIT $5`, before, r.Action, r.Actor, r.SubjectId, lim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.AuditEvent
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyChain recomputes every hash from genesis and checks linkage + contiguity.
func (s *Store) VerifyChain(ctx context.Context) (*pb.VerifyAuditChainResponse, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT seq,event_id,ts,actor,action,subject_type,subject_id,details,client_addr,prev_hash,hash FROM audit_events ORDER BY seq ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &pb.VerifyAuditChainResponse{Valid: true}
	prev, want := genesis, int64(1)
	for rows.Next() {
		var seq int64
		var ts time.Time
		var id, actor, action, st, sid, det, addr string
		var ph, h []byte
		if err := rows.Scan(&seq, &id, &ts, &actor, &action, &st, &sid, &det, &addr, &ph, &h); err != nil {
			return nil, err
		}
		bad := func(msg string) (*pb.VerifyAuditChainResponse, error) {
			res.Valid, res.FirstBadSeq, res.Message = false, seq, msg
			return res, nil
		}
		if seq != want {
			return bad(fmt.Sprintf("sequence gap: expected %d, found %d (event deleted or inserted?)", want, seq))
		}
		if hex.EncodeToString(ph) != hex.EncodeToString(prev) {
			return bad("prev_hash does not match the previous event's hash (chain broken)")
		}
		if c := canonicalAudit(ph, seq, ts, id, actor, action, st, sid, det, addr); hex.EncodeToString(c) != hex.EncodeToString(h) {
			return bad("stored hash does not match recomputed hash (row contents were altered)")
		}
		prev, want = h, seq+1
		res.EventsChecked++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res.HeadHash = hex.EncodeToString(prev)
	if res.Valid {
		res.Message = fmt.Sprintf("OK — %d events, hash chain intact from genesis", res.EventsChecked)
	}
	return res, nil
}
