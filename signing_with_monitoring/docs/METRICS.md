# Metric catalogue

*Generated from a live scrape of `signerd` (`/metrics` on :9100, host :8484) and `sigprobe` (:9101) by `observability/tools/gen_docs.py` — do not edit by hand.*

60 application metrics (plus the standard Go runtime and process metrics, `go_*` / `process_*`). Types: **counter** only goes up (use `rate()`/`increase()`); **gauge** is a current value; **histogram** has `_bucket/_sum/_count`.

| Metric | Type | Labels | What it measures |
|---|---|---|---|
| `probe_last_success_timestamp_seconds` | gauge | — | Unix time of the last fully successful run. |
| `probe_primary_matches_signing_key` | gauge | — | 1 if the key that signed is the bundle's primary (briefly 0 during a rotation is normal). |
| `probe_runs_total` | counter | outcome | Probe runs by outcome. |
| `probe_signing_key_allowed_by_bundle` | gauge | — | 1 if the key that just signed is allowed by the trust bundle (window, state, revocation). |
| `probe_step_duration_histogram_seconds` | histogram | step | Step durations. |
| `probe_step_duration_seconds` | gauge | step | Duration of the step in the last run. |
| `probe_step_success` | gauge | step | 1 if the step passed in the last run. |
| `probe_trust_bundle_expires_in_seconds` | gauge | — | Validity margin of the last fetched trust bundle. |
| `probe_trust_continuity_ok` | gauge | — | 1 if the newest bundle is a legal successor of the previous one (nothing deleted, nothing un-revoked, no window reopened). |
| `probe_trust_root_changed_total` | counter | — | Times the trust root differed from the pinned one. MUST stay 0. |
| `probe_trust_version` | gauge | — | trust_version seen by the probe. |
| `signer_audit_chain_events_checked` | gauge | — | Events covered by the last chain verification. |
| `signer_audit_chain_last_verified_timestamp_seconds` | gauge | — | Unix time of the last chain verification (stale = the verifier job stopped). |
| `signer_audit_chain_valid` | gauge | — | 1 if the last full hash-chain verification passed, 0 if it found tampering. Alert on 0. |
| `signer_audit_chain_verify_duration_seconds` | gauge | — | How long the last chain verification took (grows with the log). |
| `signer_audit_events_total` | counter | action | Audit events by action (true total from the database). |
| `signer_audit_head_seq` | gauge | — | Sequence number of the newest audit event. |
| `signer_build_info` | gauge | environment, go_version, key_backend, version | Static build/posture info (value is always 1). |
| `signer_db_ping_seconds` | gauge | — | Postgres ping latency. |
| `signer_db_pool_idle_connections` | gauge | — | Idle connections. |
| `signer_db_pool_in_use_connections` | gauge | — | Connections in use. |
| `signer_db_pool_open_connections` | gauge | — | Open connections in the Go pool. |
| `signer_db_pool_wait_count_total` | counter | — | Times a request had to wait for a free connection. |
| `signer_db_pool_wait_seconds_total` | counter | — | Total time spent waiting for a free connection. |
| `signer_db_up` | gauge | — | 1 if Postgres answered a ping. |
| `signer_grpc_request_duration_seconds` | histogram | method | gRPC latency. |
| `signer_grpc_requests_total` | counter | code, method | gRPC calls. |
| `signer_http_in_flight_requests` | gauge | — | REST requests currently being served. |
| `signer_http_request_duration_seconds` | histogram | route | REST latency. |
| `signer_http_requests_total` | counter | method, route, status | REST requests. |
| `signer_key_unwrap_failures_total` | counter | — | Private-key unwrap failures (wrong MASTER_KEY_HEX or corrupted row). MUST stay 0. |
| `signer_keys` | gauge | state | Keys by EFFECTIVE state. |
| `signer_last_rotation_timestamp_seconds` | gauge | — | Unix time of the last rotation. |
| `signer_next_rotation_timestamp_seconds` | gauge | — | Unix time of the next automatic rotation (0 = none scheduled). |
| `signer_no_primary_key` | gauge | — | 1 if there is no primary key (Sign without key_id fails). |
| `signer_observability_snapshot_failures_total` | counter | — | Failed state snapshots (database errors at scrape time). |
| `signer_primary_key_age_seconds` | gauge | — | Seconds since the current primary started signing. |
| `signer_primary_key_info` | gauge | algorithm, key_id | The current primary signing key (value 1). |
| `signer_rotation_halted` | gauge | — | 1 if key rotation is HALTED. |
| `signer_rotation_interval_seconds` | gauge | — | Automatic rotation interval. |
| `signer_rotation_mode` | gauge | mode | Rotation mode (1 for the active mode). |
| `signer_rotation_overlap_seconds` | gauge | — | Overlap during which a retiring key still signs. |
| `signer_rotations_total` | counter | outcome, trigger | Rotation attempts by trigger (auto|manual) and outcome (success|halted|lead_time|failed). |
| `signer_sign_duration_seconds` | histogram | mode, outcome | End-to-end Sign latency inside the service. |
| `signer_sign_message_bytes` | histogram | mode | Size of content uploaded to the server for signing (Pure mode / server-side hashing). |
| `signer_sign_rejections_total` | counter | reason | Rejected Sign calls by reason (weak_hash, key_pending, key_retired, key_revoked, no_primary, too_large, cannot_unwrap, invalid, other). |
| `signer_sign_requests_total` | counter | hash, mode, outcome, target_type | Sign calls by mode, pre-hash, target type and outcome (success|rejected|error). |
| `signer_sign_self_verify_failures_total` | counter | — | Fresh signatures that failed the service's own verification. MUST stay 0. |
| `signer_sign_source_bytes_total` | counter | mode | Bytes of content covered by signatures (the original size, even when only a digest was sent). |
| `signer_signatures_by_key_total` | counter | key_id | Signatures per key (primary and retiring keys only, to bound cardinality). |
| `signer_signatures_total` | counter | mode | Signatures stored, by mode (true total from the database). |
| `signer_trust_bundle_fetches_total` | counter | — | Trust bundle downloads. |
| `signer_trust_bundle_generate_duration_seconds` | histogram | — | Time to build and sign the trust bundle. |
| `signer_trust_bundle_keys` | gauge | — | Keys listed in the trust bundle. |
| `signer_trust_bundle_last_fetch_timestamp_seconds` | gauge | — | Unix time of the last trust bundle download (verifiers stopped fetching if this goes stale). |
| `signer_trust_bundle_size_bytes` | gauge | — | Size of the last generated trust bundle. |
| `signer_trust_bundle_ttl_seconds` | gauge | — | Validity window stamped on each fetched bundle (verifiers fail closed afterwards). |
| `signer_trust_version` | gauge | — | Current trust bundle version (monotonic; changes only on key/state/primary actions). |
| `signer_verification_material_requests_total` | counter | kind | GetVerificationMaterial calls by kind (key|signature). |
| `signer_verify_requests_total` | counter | result | Verify calls by result (trusted|untrusted|invalid). |
