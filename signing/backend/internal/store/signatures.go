package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	pb "mldsasigner/gen/signer/v1"
)

// InsertSignature stores the signature and its SIGN_SUCCEEDED audit event atomically.
func (s *Store) InsertSignature(ctx context.Context, r *pb.SignatureRecord, audit AuditInput) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	seq, err := s.AppendAudit(ctx, tx, audit)
	if err != nil {
		return 0, err
	}
	labels, _ := json.Marshal(r.Target.GetLabels())
	d := r.TargetDigest
	_, err = tx.ExecContext(ctx, `INSERT INTO signatures(signature_id,key_id,parameter_set,mode,hash_alg,context,digest_alg,digest,source_size,
		target_type,target_name,target_uri,target_service,target_labels,reason,request_id,actor,created_at,signature,audit_seq)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		r.SignatureId, r.KeyId, int32(r.ParameterSet), int32(r.Mode), int32(r.HashAlgorithm), r.Context, int32(d.Algorithm), d.Value, int64(d.SourceSizeBytes),
		int32(r.Target.Type), r.Target.Name, r.Target.Uri, r.Target.Service, string(labels), r.Reason, r.RequestId, r.Actor, r.CreatedAt.AsTime(), r.Signature, seq)
	if err != nil {
		return 0, err
	}
	return seq, tx.Commit()
}

const sigCols = `signature_id,key_id,parameter_set,mode,hash_alg,context,digest_alg,digest,source_size,target_type,target_name,target_uri,target_service,target_labels,reason,request_id,actor,created_at,signature,audit_seq`

func scanSig(r rowScanner) (*pb.SignatureRecord, error) {
	s := &pb.SignatureRecord{Target: &pb.Target{}, TargetDigest: &pb.Digest{}}
	var ps, mode, ha, da, tt int32
	var size int64
	var labels string
	var created time.Time
	if err := r.Scan(&s.SignatureId, &s.KeyId, &ps, &mode, &ha, &s.Context, &da, &s.TargetDigest.Value, &size, &tt,
		&s.Target.Name, &s.Target.Uri, &s.Target.Service, &labels, &s.Reason, &s.RequestId, &s.Actor, &created, &s.Signature, &s.AuditSeq); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s.ParameterSet, s.Mode, s.HashAlgorithm = pb.ParameterSet(ps), pb.SigningMode(mode), pb.HashAlgorithm(ha)
	s.TargetDigest.Algorithm, s.TargetDigest.SourceSizeBytes = pb.HashAlgorithm(da), uint64(size)
	s.Target.Type = pb.TargetType(tt)
	_ = json.Unmarshal([]byte(labels), &s.Target.Labels)
	s.CreatedAt = tsPB(created)
	return s, nil
}

func (s *Store) GetSignature(ctx context.Context, id string) (*pb.SignatureRecord, error) {
	return scanSig(s.DB.QueryRowContext(ctx, `SELECT `+sigCols+` FROM signatures WHERE signature_id=$1`, id))
}

func (s *Store) ListSignatures(ctx context.Context, r *pb.ListSignaturesRequest) ([]*pb.SignatureRecord, error) {
	lim := int(r.Limit)
	if lim <= 0 || lim > 500 {
		lim = 50
	}
	before := r.BeforeSeq
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+sigCols+` FROM signatures
		WHERE audit_seq<$1 AND ($2='' OR key_id=$2) AND ($3='' OR signature_id=$3) AND ($4=0 OR target_type=$4)
		AND ($5='' OR actor=$5) AND ($6='' OR target_name ILIKE '%'||$6||'%') AND (length($8::bytea)=0 OR digest=$8::bytea)
		ORDER BY audit_seq DESC LIMIT $7`, before, r.KeyId, r.SignatureId, int32(r.TargetType), r.Actor, r.TargetNameContains, lim, r.Digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.SignatureRecord
	for rows.Next() {
		x, err := scanSig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
