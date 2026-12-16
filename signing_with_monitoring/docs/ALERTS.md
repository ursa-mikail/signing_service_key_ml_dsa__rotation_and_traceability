# Alert catalogue

*Generated from `observability/prometheus/rules/*-alerts.yml` by `observability/tools/gen_docs.py` — do not edit by hand.*

52 alerts. **critical** = page now · **warning** = look today · **info** = awareness. `control` = the kind of assurance the alert supports.

## signer-security

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `SignerAuditChainBroken` | **critical** | integrity / audit-integrity | `signer_audit_chain_valid == 0` | 0m | AUDIT LOG TAMPERING: the hash chain no longer verifies. The background verifier recomputed the audit chain and found an edited or deleted event. Treat as a security incident: preserve the database, compare with the last externally anchored head hash, see signerd logs for the first bad seq. |
| `SignerKeyUnwrapFailure` | **critical** | key-management / key-protection | `increase(signer_key_unwrap_failures_total[5m]) > 0` | 0m | A private key could not be unwrapped. Wrong MASTER_KEY_HEX, a restored database with a different key, or a corrupted/tampered key row. |
| `SignerNoPrimaryKey` | **critical** | key-management / key-lifecycle | `signer_no_primary_key == 1` | 1m | There is no primary signing key — Sign without key_id fails. The primary was retired/revoked with no replacement. Promote a pending key (UI: Keys → Make primary, or RotateNow). |
| `SignerRotationHaltedTooLong` | **critical** | key-management / change-control | `signer_rotation_halted == 1` | 24h | Key rotation has been halted for over 24 hours. Forgotten freeze: the key is ageing beyond policy. |
| `SignerSelfVerificationFailure` | **critical** | crypto-policy / crypto-correctness | `increase(signer_sign_self_verify_failures_total[5m]) > 0` | 0m | A fresh signature failed the service's own verification. Possible memory/hardware fault or crypto-library defect. Stop relying on new signatures until understood. |
| `SignerSigningWithoutAudit` | **critical** | integrity / audit-completeness | `(sum(increase(signer_signatures_total[10m])) > 0) and on() (increase(signer_audit_head_seq[10m]) == 0)` | 0m | Signatures are being created but the audit log is not advancing. Every signature must have an audit event. This should be impossible (same transaction); investigate immediately. |
| `SignerAuditVerifierStale` | **warning** | integrity / audit-integrity | `time() - signer_audit_chain_last_verified_timestamp_seconds > 300` | 1m | Audit chain has not been verified for over 5 minutes. Integrity of the audit log is unproven while this fires (verifier stopped, or DB unreachable). |
| `SignerAutoRotationOverdue` | **warning** | key-management / key-lifecycle | `(signer_rotation_mode{mode="auto"} == 1) and (signer_rotation_halted == 0) and (signer_next_rotation_timestamp_seconds > 0) and (time() - signer_next_rotation_timestamp_seconds > 60)` | 0m | Automatic rotation is overdue by more than a minute. The scheduler claimed a rotation but it has not completed; see signerd logs (lead time? no pending key? database?). |
| `SignerDemoKeyStorageInProduction` | **warning** | posture / key-protection | `signer_build_info{key_backend=~".*DEMO.*", environment!~"non-production\|dev\|test\|local"} == 1` | 1m | Private keys are stored in Postgres in a production-like environment. The demo KeyBackend is active. Use an HSM/KMS-backed backend. |
| `SignerKeyRevoked` | **warning** | key-management / key-lifecycle | `increase(signer_audit_events_total{action="KEY_REVOKED"}[15m]) > 0` | 0m | A signing key was revoked. Confirm a replacement is primary (signer_no_primary_key == 0), that the compromise window is recorded, and that verifiers have the new trust_version. |
| `SignerNoPendingKeyPublished` | **warning** | trust-distribution / key-lifecycle | `(signer_rotation_mode{mode="auto"} == 1) and (signer_rotation_halted == 0) and (signer_keys{state="PENDING"} == 0)` | 5m | Automatic rotation is on but no next key is pre-published. Verifiers will not know the next key before it signs. |
| `SignerPrimaryKeyPastCryptoperiod` | **warning** | key-management / cryptoperiod | `signer_primary_key_age_seconds > 90 * 86400` | 10m | The primary signing key is older than the 90-day rotation policy. Rotate (or fix the automatic rotation). Adjust the threshold to your own key-management policy. |
| `SignerRejectionSpike` | **warning** | crypto-policy / access-anomaly | `sum(increase(signer_sign_rejections_total[5m])) > 20` | 0m | Unusual number of rejected Sign requests. Look at signer_sign_rejections_total by reason, then the SIGN_REJECTED events in the audit trail (actor, key, reason). |
| `SignerRotationHalted` | **warning** | key-management / change-control | `signer_rotation_halted == 1` | 30m | Key rotation has been HALTED for over 30 minutes. A freeze is in effect. Make sure it was intentional and has an owner and an end date. |
| `SignerRotationRefused` | **warning** | key-management / change-control | `increase(signer_rotations_total{outcome=~"lead_time\|failed"}[15m]) > 0` | 0m | A rotation attempt was refused or failed. outcome={{ $labels.outcome }} trigger={{ $labels.trigger }}. 'lead_time' means a key was promoted before verifiers had time to learn it. |
| `SignerStaleKeyUsage` | **info** | key-management / key-lifecycle | `increase(signer_sign_rejections_total{reason=~"key_revoked\|key_pending\|key_retired"}[10m]) > 0` | 0m | Callers are still using retired, pending or revoked keys. They pinned a key_id instead of omitting it. Find them in the audit trail and have them omit key_id. |
| `SignerWeakHashAttempts` | **info** | crypto-policy / crypto-policy-enforcement | `increase(signer_sign_rejections_total{reason="weak_hash"}[15m]) > 5` | 0m | Repeated attempts to use a pre-hash weaker than the key allows. Misconfigured client, or policy probing. |

## signer-trust

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `SignerProbeStale` | **critical** | availability / end-to-end-assurance | `time() - probe_last_success_timestamp_seconds > 120` | 0m | No fully successful canary run for 2 minutes. Either a step is failing or the probe itself stopped. |
| `SignerProbeStepFailing` | **critical** | availability / end-to-end-assurance | `probe_step_success == 0` | 1m | Canary step '{{ $labels.step }}' is failing. sign/verify = the service is not producing trusted signatures; material = a signature does not verify OFFLINE with the exported key; trust = the trust bundle failed signature/expiry/rollback/continuity checks. |
| `SignerSigningKeyNotAllowedByBundle` | **critical** | trust-distribution / trust-integrity | `probe_signing_key_allowed_by_bundle == 0` | 30s | The key that just signed is not allowed by the published trust bundle. Signatures made now would be rejected by verifiers. |
| `SignerTrustContinuityBroken` | **critical** | trust-distribution / trust-integrity | `probe_trust_continuity_ok == 0` | 0m | The trust bundle is not a legal successor of the previous one. A key was deleted, a revocation reverted, or a signing window reopened. Do not trust new bundles until explained. |
| `SignerTrustRootChanged` | **critical** | trust-distribution / trust-integrity | `increase(probe_trust_root_changed_total[10m]) > 0` | 0m | The trust root key differs from the pinned one. Either an unplanned root rotation or an impersonated service. |
| `SignerTrustBundleShortValidity` | **warning** | trust-distribution / trust-integrity | `probe_trust_bundle_expires_in_seconds < 3600` | 5m | A freshly fetched trust bundle is valid for under an hour. TRUST_TTL_HOURS is very short; verifiers fail closed when it passes. |

## signer-availability

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `PostgresDown` | **critical** | availability / availability | `pg_up == 0` | 30s | Postgres exporter cannot reach the database. |
| `SignerDatabaseDown` | **critical** | availability / availability | `signer_db_up == 0` | 30s | The signer cannot reach Postgres (keys, signatures and audit log live there). |
| `SignerDown` | **critical** | availability / availability | `up{job="signer"} == 0` | 30s | The signing service is not answering Prometheus scrapes. |
| `SignerErrorBudgetFastBurn` | **critical** | availability / availability | `signer:sign_error_budget_burn:5m > 14.4 and signer:sign_error_budget_burn:1h > 14.4` | 0m | Sign is burning its 99.9% error budget 14x too fast. Server-side errors only (rejections caused by clients are excluded). |
| `HttpServerErrors` | **warning** | availability / availability | `sum(rate(signer_http_requests_total{status=~"5.."}[5m])) > 0.05` | 5m | REST API is returning 5xx responses. |
| `NginxDown` | **warning** | availability / availability | `nginx_up == 0` | 30s | The UI/API reverse proxy is down. |
| `PostgresDeadlocks` | **warning** | availability / availability | `increase(pg_stat_database_deadlocks{datname="signer"}[10m]) > 0` | 0m | Deadlocks in the signer database. |
| `SignerDatabasePoolWaiting` | **warning** | availability / availability | `rate(signer_db_pool_wait_seconds_total[5m]) > 0.1` | 5m | Requests are waiting for a free database connection. |
| `SignerHighErrorRate` | **warning** | availability / availability | `signer:sign_error_ratio:rate5m > 0.01` | 5m | More than 1% of Sign calls fail server-side. |
| `SignerHighGoroutines` | **warning** | availability / availability | `go_goroutines{job="signer"} > 5000` | 10m | Goroutine count is very high (leak or overload). |
| `SignerHighLatency` | **warning** | availability / availability | `signer:sign_latency_seconds:p99_5m > 0.5` | 10m | p99 Sign latency above 500 ms. |

## stack-pipeline

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `TargetDown` | **warning** | monitoring / monitoring-coverage | `up == 0` | 1m | Scrape target {{ $labels.job }}/{{ $labels.instance }} is down. |
| `Watchdog` | **none** | monitoring / monitoring-pipeline | `vector(1)` | 0m | Always firing. If this stops reaching the receiver, alerting is broken.. |

## prometheus

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `PrometheusNotConnectedToAlertmanager` | **critical** | monitoring / monitoring-pipeline | `prometheus_notifications_alertmanagers_discovered < 1` | 1m | Prometheus has no Alertmanager: nothing can page. |
| `PrometheusNotificationsDropped` | **critical** | monitoring / monitoring-pipeline | `increase(prometheus_notifications_dropped_total[5m]) > 0` | 0m | Prometheus dropped alert notifications. |
| `PrometheusRuleEvaluationFailing` | **critical** | monitoring / monitoring-pipeline | `increase(prometheus_rule_evaluation_failures_total[5m]) > 0` | 0m | Prometheus rules are failing to evaluate (alerts may be silently missing). |
| `PrometheusScrapeSlow` | **warning** | monitoring / monitoring-coverage | `prometheus_target_interval_length_seconds{quantile="0.99"} > 3 * 5` | 10m | Scrapes are taking much longer than the configured interval. |
| `PrometheusTSDBCompactionsFailing` | **warning** | monitoring / monitoring-pipeline | `increase(prometheus_tsdb_compactions_failed_total[1h]) > 0` | 0m | Prometheus local compactions are failing (blocks to upload may be missing). |

## thanos

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `ThanosCompactHalted` | **critical** | monitoring / long-term-retention | `thanos_compact_halted == 1` | 0m | Thanos compactor HALTED on an unrecoverable error (overlapping/corrupt blocks). |
| `ThanosSidecarPrometheusUnreachable` | **critical** | monitoring / long-term-retention | `thanos_sidecar_prometheus_up == 0` | 2m | Thanos sidecar cannot reach Prometheus. |
| `ThanosSidecarUploadFailing` | **critical** | monitoring / long-term-retention | `increase(thanos_objstore_bucket_operation_failures_total{job="thanos-sidecar"}[15m]) > 0` | 0m | Thanos sidecar fails to upload blocks to object storage (history is not being kept). |
| `ThanosCompactNotRunning` | **warning** | monitoring / long-term-retention | `rate(thanos_compact_iterations_total[2h]) == 0` | 30m | Thanos compactor has not completed an iteration in over 2 hours. |
| `ThanosQueryNoStores` | **warning** | monitoring / long-term-retention | `sum(thanos_store_nodes_grpc_connections{job="thanos-query"}) < 2` | 5m | Thanos Query sees fewer than 2 store endpoints (sidecar + store gateway). |
| `ThanosSidecarNoRecentUpload` | **warning** | monitoring / long-term-retention | `(increase(thanos_shipper_uploads_total{job="thanos-sidecar"}[5h]) == 0) and on(job, instance) (time() - process_start_time_seconds{job="thanos-sidecar"} > 5 * 3600)` | 10m | Thanos sidecar has uploaded no block to object storage for over 5 hours. |
| `ThanosSidecarShipperFailures` | **warning** | monitoring / long-term-retention | `increase(thanos_shipper_upload_failures_total{job="thanos-sidecar"}[30m]) > 0` | 0m | Thanos shipper reports block upload failures. |
| `ThanosStoreObjectStoreFailing` | **warning** | monitoring / long-term-retention | `increase(thanos_objstore_bucket_operation_failures_total{job="thanos-store"}[15m]) > 0` | 0m | Thanos store gateway cannot read object storage (old data is not queryable). |

## minio-alertmanager

| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |
|---|---|---|---|---|---|
| `AlertmanagerNotificationsFailing` | **critical** | monitoring / monitoring-pipeline | `increase(alertmanager_notifications_failed_total[5m]) > 0` | 0m | Alertmanager failed to deliver notifications to {{ $labels.integration }}. |
| `MinioDown` | **critical** | monitoring / long-term-retention | `up{job="minio"} == 0` | 1m | Object storage (MinIO) is down: Thanos cannot upload or read history. |
| `MinioLowFreeSpace` | **warning** | monitoring / long-term-retention | `minio_cluster_capacity_usable_free_bytes / minio_cluster_capacity_usable_total_bytes < 0.15` | 10m | Object storage has under 15% free space. |
