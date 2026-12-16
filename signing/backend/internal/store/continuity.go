package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ---- key lifecycle record ------------------------------------------------------------------

type Lifecycle struct {
	KeyID                 string
	PublishedTrustVersion int64
	PublishedAt           time.Time
	EndReason             string // "", rotated, retired, revoked
	EndNote               string
}

func (s *Store) GetLifecycle(ctx context.Context, keyID string) (*Lifecycle, error) {
	var l Lifecycle
	err := s.DB.QueryRowContext(ctx, `SELECT key_id,published_trust_version,published_at,end_reason,end_note FROM key_lifecycle WHERE key_id=$1`, keyID).
		Scan(&l.KeyID, &l.PublishedTrustVersion, &l.PublishedAt, &l.EndReason, &l.EndNote)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &l, err
}

// ---- impact (what a key has been used for) --------------------------------------------------

type Impact struct {
	Total, Last30d, SinceCompromise int64
	LastSignedAt                    *time.Time
	Services, Actors                []CountedName
}
type CountedName struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

func (s *Store) KeyImpact(ctx context.Context, keyID string, since *time.Time) (*Impact, error) {
	var im Impact
	var last sql.NullTime
	err := s.DB.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE created_at > now() - interval '30 days'),
		count(*) FILTER (WHERE $2::timestamptz IS NOT NULL AND created_at >= $2), max(created_at) FROM signatures WHERE key_id=$1`, keyID, since).
		Scan(&im.Total, &im.Last30d, &im.SinceCompromise, &last)
	if err != nil {
		return nil, err
	}
	im.LastSignedAt = nt(last)
	for col, dst := range map[string]*[]CountedName{"target_service": &im.Services, "actor": &im.Actors} {
		rows, err := s.DB.QueryContext(ctx, `SELECT `+col+`, count(*) c FROM signatures WHERE key_id=$1 AND `+col+` <> '' GROUP BY 1 ORDER BY c DESC, 1 LIMIT 8`, keyID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n CountedName
			if err := rows.Scan(&n.Name, &n.Count); err != nil {
				rows.Close()
				return nil, err
			}
			*dst = append(*dst, n)
		}
		rows.Close()
	}
	return &im, nil
}

// ---- consumers --------------------------------------------------------------------------------

type Consumer struct {
	Name, Kind, Contact, Description, RegisteredBy string
	AutoRegistered                                 bool
	RegisteredAt                                   time.Time
	LastSeenAt                                     *time.Time
	LastSeenVersion, FetchCount                    int64
}

const consCols = `name,kind,contact,description,auto_registered,registered_at,registered_by,last_seen_at,last_seen_version,fetch_count`

func (s *Store) RegisterConsumer(ctx context.Context, c Consumer, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO consumers(name,kind,contact,description,registered_by) VALUES($1,$2,$3,$4,$5)
		ON CONFLICT (name) DO UPDATE SET kind=EXCLUDED.kind, contact=EXCLUDED.contact, description=EXCLUDED.description, auto_registered=false`,
		c.Name, c.Kind, c.Contact, c.Description, c.RegisteredBy)
	if err != nil {
		return err
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveConsumer(ctx context.Context, name string, audit AuditInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM consumers WHERE name=$1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err = s.AppendAudit(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// TouchConsumer records that `name` fetched the bundle at `version`. Unknown names are auto-registered.
func (s *Store) TouchConsumer(ctx context.Context, name string, version int64) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO consumers(name,auto_registered,registered_by,last_seen_at,last_seen_version,fetch_count)
		VALUES($1,true,'auto (first bundle fetch)',now(),$2,1)
		ON CONFLICT (name) DO UPDATE SET last_seen_at=now(), last_seen_version=GREATEST(consumers.last_seen_version,$2), fetch_count=consumers.fetch_count+1`, name, version)
	return err
}

func (s *Store) ListConsumers(ctx context.Context) ([]Consumer, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+consCols+` FROM consumers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Consumer
	for rows.Next() {
		var c Consumer
		var ls sql.NullTime
		if err := rows.Scan(&c.Name, &c.Kind, &c.Contact, &c.Description, &c.AutoRegistered, &c.RegisteredAt, &c.RegisteredBy, &ls, &c.LastSeenVersion, &c.FetchCount); err != nil {
			return nil, err
		}
		c.LastSeenAt = nt(ls)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- recent lifecycle events (for the "what changed" feed) -----------------------------------

type Change struct {
	Seq                                            int64
	TS                                             time.Time
	Actor, Action, SubjectType, SubjectID, Details string
}

func (s *Store) RecentChanges(ctx context.Context, limit int) ([]Change, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT seq,ts,actor,action,subject_type,subject_id,details FROM audit_events
		WHERE action IN ('KEY_CREATED','KEY_ROTATED','KEY_RETIRED','KEY_REVOKED','ROTATION_HALTED','ROTATION_RESUMED','ROTATION_POLICY_CHANGED','CONSUMER_REGISTERED','CONSUMER_REMOVED')
		ORDER BY seq DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Seq, &c.TS, &c.Actor, &c.Action, &c.SubjectType, &c.SubjectID, &c.Details); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// KeyEvents returns the audit events whose subject is this key, oldest first.
func (s *Store) KeyEvents(ctx context.Context, keyID string) ([]Change, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT seq,ts,actor,action,subject_type,subject_id,details FROM audit_events
		WHERE subject_type='key' AND subject_id=$1 ORDER BY seq`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Seq, &c.TS, &c.Actor, &c.Action, &c.SubjectType, &c.SubjectID, &c.Details); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
