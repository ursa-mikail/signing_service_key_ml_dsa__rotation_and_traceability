package store

import (
	"context"
	"encoding/hex"
	"strings"
	"time"
)

// SigHit is one signature matched by a search.
type SigHit struct {
	ID, KeyID, Name, Service, Actor, Reason, DigestHex string
	Time                                               time.Time
}

// KeyUse is how a key has actually been used.
type KeyUse struct {
	Count       int64
	First, Last *time.Time
}

var likeEsc = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// SearchSignatures matches every whitespace-separated term (AND) against the id, key, file name, uri, service,
// actor, reason, labels and request id, or as a prefix of the content digest, within an optional time range.
func (s *Store) SearchSignatures(ctx context.Context, terms []string, from, to *time.Time, limit int) ([]SigHit, int, error) {
	where := []string{"TRUE"}
	args := []any{}
	add := func(v any) string { args = append(args, v); return "$" + itoa(len(args)) }
	hay := `(signature_id||' '||key_id||' '||target_name||' '||target_uri||' '||target_service||' '||actor||' '||reason||' '||target_labels||' '||request_id)`
	for _, t := range terms {
		w := add("%" + likeEsc.Replace(t) + "%")
		cond := hay + " ILIKE " + w
		if isHex(t) && len(t) >= 4 {
			cond += " OR encode(digest,'hex') LIKE " + add(strings.ToLower(t)+"%")
		}
		where = append(where, "("+cond+")")
	}
	if from != nil {
		where = append(where, "created_at >= "+add(*from))
	}
	if to != nil {
		where = append(where, "created_at <= "+add(*to))
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM signatures WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT signature_id,key_id,target_name,target_service,actor,reason,digest,created_at FROM signatures WHERE `+w+` ORDER BY created_at DESC LIMIT `+itoa(limit), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []SigHit
	for rows.Next() {
		var h SigHit
		var d []byte
		if err := rows.Scan(&h.ID, &h.KeyID, &h.Name, &h.Service, &h.Actor, &h.Reason, &d, &h.Time); err != nil {
			return nil, 0, err
		}
		h.DigestHex = hex.EncodeToString(d)
		out = append(out, h)
	}
	return out, total, rows.Err()
}

// KeyUsage returns first/last/count of signatures per key.
func (s *Store) KeyUsage(ctx context.Context) (map[string]KeyUse, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key_id, count(*), min(created_at), max(created_at) FROM signatures GROUP BY key_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]KeyUse{}
	for rows.Next() {
		var id string
		var u KeyUse
		var f, l time.Time
		if err := rows.Scan(&id, &u.Count, &f, &l); err != nil {
			return nil, err
		}
		u.First, u.Last = &f, &l
		out[id] = u
	}
	return out, rows.Err()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}
