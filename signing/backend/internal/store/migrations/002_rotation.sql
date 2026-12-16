-- Key rotation + continuity: windows, succession links, primary pointer, trust-bundle version, trust root.
ALTER TABLE keys
  ADD COLUMN signing_not_before      TIMESTAMPTZ,
  ADD COLUMN signing_not_after       TIMESTAMPTZ,
  ADD COLUMN supersedes              TEXT NOT NULL DEFAULT '',
  ADD COLUMN superseded_by           TEXT NOT NULL DEFAULT '',
  ADD COLUMN compromise_window_start TIMESTAMPTZ;

UPDATE keys SET signing_not_before = created_at WHERE state = 1;

CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);

-- monotonically increasing; bumped on EVERY change to the published key set / states / primary.
CREATE TABLE trust_state (id INT PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL, updated_at TIMESTAMPTZ NOT NULL);
INSERT INTO trust_state VALUES (1, 1, now());

-- The key that signs signing-<env>.json. NEVER one of the keys listed in it.
-- DEMO: wrapped in Postgres like everything else. Production: offline root / HSM / threshold.
CREATE TABLE trust_root (
  id INT PRIMARY KEY CHECK (id = 1), parameter_set INT NOT NULL, public_key BYTEA NOT NULL,
  fingerprint TEXT NOT NULL, enc_seed BYTEA NOT NULL, created_at TIMESTAMPTZ NOT NULL
);

-- Upgrading a v1 database: newest ACTIVE key becomes the primary.
INSERT INTO settings (k, v) SELECT 'primary_key_id', key_id FROM keys WHERE state = 1 ORDER BY created_at DESC LIMIT 1;
