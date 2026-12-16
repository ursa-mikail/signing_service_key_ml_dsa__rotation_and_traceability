-- Continuity & traceability: per-key lifecycle record + registry of verifiers ("consumers").

-- One row per key: WHEN it became visible to verifiers (trust version) and WHY it stopped signing.
CREATE TABLE key_lifecycle (
  key_id                  TEXT PRIMARY KEY REFERENCES keys(key_id),
  published_trust_version BIGINT NOT NULL DEFAULT 0,   -- 0 = unknown (key predates this migration)
  published_at            TIMESTAMPTZ NOT NULL,
  end_reason              TEXT NOT NULL DEFAULT '' CHECK (end_reason IN ('','rotated','retired','revoked')),
  end_note                TEXT NOT NULL DEFAULT ''
);

INSERT INTO key_lifecycle (key_id, published_trust_version, published_at, end_reason, end_note)
SELECT k.key_id,
       COALESCE((SELECT (a.details::json->>'trust_version')::bigint FROM audit_events a
                 WHERE a.action='KEY_CREATED' AND a.subject_id=k.key_id ORDER BY a.seq LIMIT 1), 0),
       k.created_at,
       CASE WHEN k.revoked_at IS NOT NULL THEN 'revoked'
            WHEN k.retired_at IS NOT NULL THEN 'retired'
            WHEN k.superseded_by <> ''    THEN 'rotated' ELSE '' END,
       CASE WHEN k.revoked_at IS NOT NULL THEN k.revoke_reason ELSE '' END
FROM keys k;

-- Verifiers / services that rely on the trust bundle. They identify themselves with an
-- X-Consumer header (REST) or x-consumer metadata (gRPC) when fetching the bundle.
CREATE TABLE consumers (
  name               TEXT PRIMARY KEY,
  kind               TEXT NOT NULL DEFAULT 'verifier',
  contact            TEXT NOT NULL DEFAULT '',
  description        TEXT NOT NULL DEFAULT '',
  auto_registered    BOOLEAN NOT NULL DEFAULT false,
  registered_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  registered_by      TEXT NOT NULL DEFAULT '',
  last_seen_at       TIMESTAMPTZ,
  last_seen_version  BIGINT NOT NULL DEFAULT 0,
  fetch_count        BIGINT NOT NULL DEFAULT 0
);
