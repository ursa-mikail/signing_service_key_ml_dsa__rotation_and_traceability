-- Rotation control: manual / automatic (interval) / HALT.  One row.
CREATE TABLE rotation_policy (
  id                INT PRIMARY KEY CHECK (id = 1),
  mode              TEXT   NOT NULL DEFAULT 'manual' CHECK (mode IN ('manual','auto')),
  interval_seconds  BIGINT NOT NULL DEFAULT 7776000,   -- 90 days
  overlap_seconds   BIGINT NOT NULL DEFAULT 86400,     -- 24 h
  parameter_set     INT    NOT NULL DEFAULT 2,         -- ML-DSA-65
  key_prefix        TEXT   NOT NULL DEFAULT 'auto',
  halted            BOOLEAN NOT NULL DEFAULT false,
  halted_by         TEXT   NOT NULL DEFAULT '',
  halted_reason     TEXT   NOT NULL DEFAULT '',
  halted_at         TIMESTAMPTZ,
  next_rotation_at  TIMESTAMPTZ,
  last_rotation_at  TIMESTAMPTZ,
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by        TEXT NOT NULL DEFAULT 'system'
);
INSERT INTO rotation_policy (id) VALUES (1);
-- last rotation time for existing installs
UPDATE rotation_policy SET last_rotation_at = (SELECT max(signing_not_before) FROM keys WHERE supersedes <> '');
