-- DEV NOTE: keys.enc_seed holds the ML-DSA private seed, AES-256-GCM wrapped by MASTER_KEY_HEX.
-- Storing private key material in Postgres is a DEMO-ONLY choice. Production => HSM/KMS.
CREATE TABLE keys (
  key_id          TEXT PRIMARY KEY,
  label           TEXT NOT NULL DEFAULT '',
  parameter_set   INT  NOT NULL,
  public_key      BYTEA NOT NULL,
  fingerprint     TEXT NOT NULL,
  enc_seed        BYTEA NOT NULL,
  state           INT  NOT NULL DEFAULT 1,
  created_at      TIMESTAMPTZ NOT NULL,
  created_by      TEXT NOT NULL,
  retired_at      TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ,
  revoke_reason   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE audit_events (
  seq          BIGINT PRIMARY KEY,
  event_id     TEXT NOT NULL UNIQUE,
  ts           TIMESTAMPTZ NOT NULL,
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id   TEXT NOT NULL,
  details      TEXT NOT NULL,          -- canonical JSON text (TEXT, not jsonb: hashed byte-for-byte)
  client_addr  TEXT NOT NULL,
  prev_hash    BYTEA NOT NULL,
  hash         BYTEA NOT NULL
);
CREATE INDEX audit_action_idx  ON audit_events(action);
CREATE INDEX audit_subject_idx ON audit_events(subject_id);

CREATE TABLE signatures (
  signature_id   TEXT PRIMARY KEY,
  key_id         TEXT NOT NULL REFERENCES keys(key_id),
  parameter_set  INT NOT NULL,
  mode           INT NOT NULL,
  hash_alg       INT NOT NULL,
  context        BYTEA NOT NULL,
  digest_alg     INT NOT NULL,
  digest         BYTEA NOT NULL,
  source_size    BIGINT NOT NULL,
  target_type    INT NOT NULL,
  target_name    TEXT NOT NULL,
  target_uri     TEXT NOT NULL,
  target_service TEXT NOT NULL,
  target_labels  TEXT NOT NULL,        -- canonical JSON
  reason         TEXT NOT NULL,
  request_id     TEXT NOT NULL,
  actor          TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL,
  signature      BYTEA NOT NULL,
  audit_seq      BIGINT NOT NULL
);
CREATE INDEX sig_key_idx ON signatures(key_id);
CREATE INDEX sig_seq_idx ON signatures(audit_seq DESC);

-- Append-only enforcement (defence in depth; a DB superuser can still drop these -> see hash chain).
CREATE FUNCTION forbid_mutation() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION '% on % is forbidden (append-only)', TG_OP, TG_TABLE_NAME; END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_no_mutation BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER sig_no_mutation   BEFORE UPDATE OR DELETE ON signatures    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
