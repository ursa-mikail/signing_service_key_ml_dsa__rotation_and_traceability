#!/usr/bin/env python3
"""Generates the Grafana dashboards in ./dashboards (committed output). Run: python3 gen_dashboards.py"""
import json, os
DS = {"type": "prometheus", "uid": "thanos"}
G, Y, R, B, N = "green", "orange", "red", "blue", "text"

class Board:
    def __init__(self, uid, title, desc):
        self.d = {"uid": uid, "title": title, "description": desc, "tags": ["mldsa-signer"], "timezone": "browser", "schemaVersion": 39, "version": 1,
                  "refresh": "5s", "time": {"from": "now-15m", "to": "now"}, "panels": [], "templating": {"list": []}, "annotations": {"list": []}}
        self.id, self.y, self.x, self.rowh = 1, 0, 0, 0
    def _pos(self, w, h):
        if self.x + w > 24: self.x, self.y, self.rowh = 0, self.y + self.rowh, 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w; self.rowh = max(self.rowh, h); return pos
    def row(self, title, desc=""):
        self.y += self.rowh; self.x = 0; self.rowh = 0
        self.d["panels"].append({"id": self._i(), "type": "row", "title": title, "collapsed": False, "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        if desc: self.text(desc, 24, 2)
        else: self.y += 1
    def _i(self): self.id += 1; return self.id
    def text(self, md, w=24, h=2):
        self.d["panels"].append({"id": self._i(), "type": "text", "title": "", "gridPos": self._pos(w, h), "options": {"mode": "markdown", "content": md}, "transparent": True})
    def _targets(self, exprs, instant=False, fmt="time_series"):
        return [{"refId": chr(65 + i), "datasource": DS, "expr": e, "legendFormat": l, "instant": instant, "range": not instant, "format": fmt} for i, (e, l) in enumerate(exprs)]
    def stat(self, title, expr, w=4, h=4, unit="short", steps=None, mappings=None, legend="", desc=""):
        steps = steps or [{"color": G, "value": None}]
        self.d["panels"].append({"id": self._i(), "type": "stat", "title": title, "description": desc, "datasource": DS, "gridPos": self._pos(w, h),
            "targets": self._targets([(expr, legend)], instant=True),
            "fieldConfig": {"defaults": {"unit": unit, "mappings": mappings or [], "thresholds": {"mode": "absolute", "steps": steps}, "color": {"mode": "thresholds"}}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none", "textMode": "auto", "orientation": "auto"}})
    def ts(self, title, exprs, w=8, h=7, unit="short", desc="", stack=False):
        self.d["panels"].append({"id": self._i(), "type": "timeseries", "title": title, "description": desc, "datasource": DS, "gridPos": self._pos(w, h),
            "targets": self._targets(exprs), "fieldConfig": {"defaults": {"unit": unit, "custom": {"lineWidth": 2, "fillOpacity": 12 if stack else 0, "stacking": {"mode": "normal" if stack else "none"}}}, "overrides": []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}}})
    def table(self, title, expr, w=12, h=7, desc=""):
        self.d["panels"].append({"id": self._i(), "type": "table", "title": title, "description": desc, "datasource": DS, "gridPos": self._pos(w, h),
            "targets": self._targets([(expr, "")], instant=True, fmt="table"),
            "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "job": True, "instance": True}}}],
            "fieldConfig": {"defaults": {}, "overrides": []}, "options": {"showHeader": True}})
    def save(self, name):
        os.makedirs("dashboards", exist_ok=True)
        json.dump(self.d, open(f"dashboards/{name}", "w"), indent=1)

OKBAD = lambda ok, bad, okt="OK", badt="BAD": [{"type": "value", "options": {"1" if ok == 1 else "0": {"text": okt, "color": G, "index": 0}, "0" if ok == 1 else "1": {"text": badt, "color": R, "index": 1}}}]
OK0 = [{"color": G, "value": None}, {"color": R, "value": 1}]          # 0 = good, >=1 = bad
ZERO_GOOD = [{"color": G, "value": None}, {"color": R, "value": 1}]
ONE_GOOD = [{"color": R, "value": None}, {"color": G, "value": 1}]

# ══════════════════════════════ 1. SECURITY & COMPLIANCE ══════════════════════════════
b = Board("signer-security", "Signer — Security & Compliance", "Evidence that keys are managed, signatures are policy-compliant and the audit trail is intact. Each row maps to a control in the README (“What is monitored”).")
b.row("1 · Audit integrity — is the evidence trustworthy?", "**Control:** tamper-evident, complete audit logging. The audit log is a SHA-256 hash chain, re-verified from genesis in the background. **Broken = treat as a security incident.**")
b.stat("Audit hash chain", "min(signer_audit_chain_valid)", 5, 5, mappings=OKBAD(1, 0, "INTACT", "BROKEN"), steps=ONE_GOOD, desc="1 = last full verification passed; 0 = an event was edited or deleted.")
b.stat("Last verified", "time() - max(signer_audit_chain_last_verified_timestamp_seconds)", 5, 5, unit="s", steps=[{"color": G, "value": None}, {"color": Y, "value": 300}], desc="Stale = integrity is unproven.")
b.stat("Events verified", "max(signer_audit_chain_events_checked)", 4, 5, desc="How many events the last verification covered.")
b.stat("Audit head sequence", "max(signer_audit_head_seq)", 5, 5, desc="Monotonic. If signatures grow but this does not, alert SignerSigningWithoutAudit.")
b.stat("Verify duration", "max(signer_audit_chain_verify_duration_seconds)", 5, 5, unit="s", desc="Grows with the log; plan anchoring/pruning if it gets long.")
b.ts("Audit events by action (rate)", [("sum by (action) (rate(signer_audit_events_total[5m]))", "{{action}}")], 12, 7, desc="KEY_CREATED, KEY_ROTATED, KEY_REVOKED, SIGN_SUCCEEDED, SIGN_REJECTED, VERIFY_CALLED, ROTATION_HALTED, TRUST_BUNDLE_FETCHED…")
b.ts("Signatures vs audit head (must move together)", [("sum(signer_signatures_total)", "signatures stored"), ("max(signer_audit_head_seq)", "audit head seq")], 12, 7)
b.row("2 · Key lifecycle & custody", "**Controls:** cryptographic key management, rotation within the cryptoperiod, separation of duties/change control (halt), no signing with a missing/revoked key.")
b.stat("Primary key", "signer_primary_key_info", 6, 4, legend="{{key_id}}", desc="The key every caller without key_id signs with.", steps=[{"color": B, "value": None}])
b.stat("Primary exists?", "max(signer_no_primary_key)", 3, 4, mappings=OKBAD(0, 1, "YES", "NONE"), steps=ZERO_GOOD)
b.stat("Primary key age", "max(signer_primary_key_age_seconds)", 4, 4, unit="s", steps=[{"color": G, "value": None}, {"color": Y, "value": 60 * 86400}, {"color": R, "value": 90 * 86400}], desc="Compare with your cryptoperiod policy (alert at 90 days).")
b.stat("Rotation", "max(signer_rotation_halted)", 3, 4, mappings=[{"type": "value", "options": {"0": {"text": "running", "color": G, "index": 0}, "1": {"text": "HALTED", "color": R, "index": 1}}}], steps=ZERO_GOOD)
b.stat("Next rotation in", "clamp_min(max(signer_next_rotation_timestamp_seconds) - time(), 0)", 4, 4, unit="s", steps=[{"color": B, "value": None}], desc="0 = none scheduled (manual mode or halted).")
b.stat("Revoked keys", "max(signer_keys{state=\"REVOKED\"})", 4, 4, steps=[{"color": G, "value": None}, {"color": Y, "value": 1}], desc="Tombstones are kept forever; a new one is notable.")
b.ts("Keys by state", [("sum by (state) (signer_keys)", "{{state}}")], 8, 7, stack=True, desc="PENDING → ACTIVE → RETIRING → RETIRED; REVOKED from any state.")
b.ts("Rotations (per 5 min)", [("sum by (trigger, outcome) (increase(signer_rotations_total[5m]))", "{{trigger}} / {{outcome}}")], 8, 7, desc="outcome: success, halted (refused by freeze), lead_time (refused: key not published long enough), failed.")
b.ts("Trust bundle version", [("max(signer_trust_version)", "trust_version")], 8, 7, desc="Changes only on key actions (create/rotate/retire/revoke). Verifiers must never accept a lower one.")
b.row("3 · Crypto-policy enforcement", "**Controls:** approved algorithms only (FIPS 204), hash strength ≥ key strength, no signing outside policy, self-verification of every signature.")
b.ts("Rejected Sign requests by reason", [("sum by (reason) (increase(signer_sign_rejections_total[5m]))", "{{reason}}")], 8, 7, stack=True, desc="weak_hash, key_pending/retired/revoked, no_primary, too_large, cannot_unwrap, invalid…")
b.ts("Signatures by mode and pre-hash (rate)", [("sum by (mode, hash) (rate(signer_sign_requests_total{outcome=\"success\"}[5m]))", "{{mode}} / {{hash}}")], 8, 7, desc="Confirms only approved pre-hashes are in use.")
b.ts("Verification results", [("sum by (result) (increase(signer_verify_requests_total[5m]))", "{{result}}")], 8, 7, desc="trusted | untrusted (valid but key revoked/pending) | invalid (tampered).")
b.stat("Key-unwrap failures", "sum(signer_key_unwrap_failures_total)", 4, 4, steps=ZERO_GOOD, desc="MUST be 0: wrong master key or tampered key row.")
b.stat("Self-verify failures", "sum(signer_sign_self_verify_failures_total)", 4, 4, steps=ZERO_GOOD, desc="MUST be 0: every fresh signature is verified before release.")
b.stat("Data signed (total)", "sum(signer_sign_source_bytes_total)", 4, 4, unit="bytes", steps=[{"color": B, "value": None}], desc="Original content size covered, even when only a digest was sent.")
b.table("Posture (build / key custody)", "signer_build_info", 12, 4, desc="key_backend shows where private keys live. A DEMO backend in a production environment alerts.")
b.row("4 · End-to-end trust (synthetic canary)", "**Control:** assurance that a real client + a real verifier succeed right now: sign → service verify → OFFLINE verify → trust bundle signature, expiry, rollback, continuity.")
for step in ["sign", "verify", "material", "trust"]:
    b.stat(f"Canary: {step}", f"probe_step_success{{step=\"{step}\"}}", 3, 4, mappings=OKBAD(1, 0, "PASS", "FAIL"), steps=ONE_GOOD)
b.stat("Trust continuity", "min(probe_trust_continuity_ok)", 4, 4, mappings=OKBAD(1, 0, "OK", "BROKEN"), steps=ONE_GOOD, desc="New bundle is a legal successor: nothing deleted, nothing un-revoked, no window reopened.")
b.stat("Signing key allowed by bundle", "min(probe_signing_key_allowed_by_bundle)", 4, 4, mappings=OKBAD(1, 0, "YES", "NO"), steps=ONE_GOOD)
b.stat("Trust root changed", "sum(probe_trust_root_changed_total)", 4, 4, steps=ZERO_GOOD, desc="Pinned root key differs from the one served. MUST be 0.")
b.ts("Canary step duration", [("probe_step_duration_seconds", "{{step}}")], 12, 7, unit="s")
b.ts("Trust bundle freshness", [("probe_trust_bundle_expires_in_seconds", "valid for")], 12, 7, unit="s")
b.row("5 · Alerts firing right now")
b.table("Firing alerts (excluding the always-on Watchdog)", "ALERTS{alertstate=\"firing\", alertname!=\"Watchdog\"}", 24, 6)
b.save("signer-security.json")

# ══════════════════════════════ 2. SERVICE HEALTH (RED) ══════════════════════════════
h = Board("signer-health", "Signer — Service health (RED)", "Rate, Errors, Duration for Sign/Verify, plus database, proxy and runtime health.")
h.row("Sign: rate · errors · duration")
h.stat("Sign success ratio (5m)", "1 - signer:sign_error_ratio:rate5m", 4, 4, unit="percentunit", steps=[{"color": R, "value": None}, {"color": Y, "value": 0.99}, {"color": G, "value": 0.999}], desc="Server-side failures only; client rejections are not errors. SLO 99.9%.")
h.stat("p99 latency", "signer:sign_latency_seconds:p99_5m", 4, 4, unit="s", steps=[{"color": G, "value": None}, {"color": Y, "value": 0.25}, {"color": R, "value": 0.5}])
h.stat("Requests/s", "sum(rate(signer_sign_requests_total[1m]))", 4, 4, unit="reqps", steps=[{"color": B, "value": None}])
h.stat("Error budget burn (1h)", "signer:sign_error_budget_burn:1h", 4, 4, steps=[{"color": G, "value": None}, {"color": Y, "value": 1}, {"color": R, "value": 14.4}], desc=">1 = burning faster than the 99.9% budget allows; >14.4 pages.")
h.stat("In flight", "signer_http_in_flight_requests", 4, 4, steps=[{"color": B, "value": None}])
h.stat("Service up", "min(up{job=\"signer\"})", 4, 4, mappings=OKBAD(1, 0, "UP", "DOWN"), steps=ONE_GOOD)
h.ts("Sign requests by outcome", [("sum by (outcome) (rate(signer_sign_requests_total[1m]))", "{{outcome}}")], 8, 7, unit="reqps", stack=True)
h.ts("Sign latency", [("signer:sign_latency_seconds:p50_5m", "p50"), ("histogram_quantile(0.95, sum by (le) (rate(signer_sign_duration_seconds_bucket{outcome=\"success\"}[5m])))", "p95"), ("signer:sign_latency_seconds:p99_5m", "p99")], 8, 7, unit="s")
h.ts("Data covered by signatures", [("sum by (mode) (rate(signer_sign_source_bytes_total[1m]))", "{{mode}}")], 8, 7, unit="Bps", desc="Throughput of signed content (digest-only multi-GB signing shows here).")
h.row("API transport")
h.ts("REST requests by status", [("sum by (status) (rate(signer_http_requests_total[1m]))", "{{status}}")], 8, 7, unit="reqps", stack=True)
h.ts("REST latency p95 by route", [("histogram_quantile(0.95, sum by (le, route) (rate(signer_http_request_duration_seconds_bucket[5m])))", "{{route}}")], 8, 7, unit="s")
h.ts("gRPC calls by code", [("sum by (method, code) (rate(signer_grpc_requests_total[1m]))", "{{method}} {{code}}")], 8, 7, unit="reqps")
h.row("Database (keys, signatures, audit log)")
h.stat("Postgres reachable", "min(signer_db_up)", 4, 4, mappings=OKBAD(1, 0, "UP", "DOWN"), steps=ONE_GOOD)
h.stat("DB ping", "max(signer_db_ping_seconds)", 4, 4, unit="s", steps=[{"color": G, "value": None}, {"color": Y, "value": 0.05}, {"color": R, "value": 0.25}])
h.ts("Connection pool", [("signer_db_pool_open_connections", "open"), ("signer_db_pool_in_use_connections", "in use"), ("signer_db_pool_idle_connections", "idle")], 8, 5)
h.ts("Time waiting for a connection", [("rate(signer_db_pool_wait_seconds_total[5m])", "wait s/s")], 8, 5, unit="s")
h.ts("Postgres backends / transactions", [("pg_stat_database_numbackends{datname=\"signer\"}", "backends"), ("rate(pg_stat_database_xact_commit{datname=\"signer\"}[1m])", "commits/s")], 12, 6)
h.ts("Database size", [("pg_database_size_bytes{datname=\"signer\"}", "signer db")], 12, 6, unit="bytes")
h.row("Edge proxy and runtime")
h.ts("nginx connections / requests", [("nginx_connections_active", "active connections"), ("rate(nginx_http_requests_total[1m])", "requests/s")], 8, 6)
h.ts("Goroutines", [("go_goroutines{job=\"signer\"}", "signer"), ("go_goroutines{job=\"sigprobe\"}", "sigprobe")], 8, 6)
h.ts("Memory (heap in use)", [("go_memstats_heap_inuse_bytes{job=\"signer\"}", "signer"), ("process_resident_memory_bytes{job=\"signer\"}", "signer RSS")], 8, 6, unit="bytes")
h.save("signer-health.json")

# ══════════════════════════════ 3. MONITORING STACK ══════════════════════════════
m = Board("monitoring-stack", "Monitoring stack — Prometheus, Thanos, MinIO, Alertmanager", "Who watches the watchers: health of the pipeline that stores history and sends alerts.")
m.row("Coverage — is everything being scraped?")
m.stat("Targets up", "sum(up)", 4, 4, steps=[{"color": G, "value": None}], desc="Scrape targets answering.")
m.stat("Targets DOWN", "count(up == 0) or vector(0)", 4, 4, steps=ZERO_GOOD)
m.stat("Watchdog firing", "max(ALERTS{alertname=\"Watchdog\", alertstate=\"firing\"}) or vector(0)", 4, 4, mappings=OKBAD(1, 0, "YES", "NO"), steps=ONE_GOOD, desc="Must always be firing. If it disappears, the alert pipeline is broken.")
m.stat("Alertmanager reachable", "min(up{job=\"alertmanager\"})", 4, 4, mappings=OKBAD(1, 0, "UP", "DOWN"), steps=ONE_GOOD)
m.stat("Alerts firing", "count(ALERTS{alertstate=\"firing\", alertname!=\"Watchdog\"}) or vector(0)", 4, 4, steps=ZERO_GOOD)
m.stat("Rule failures (5m)", "sum(increase(prometheus_rule_evaluation_failures_total[5m]))", 4, 4, steps=ZERO_GOOD)
m.table("Targets", "up", 24, 6)
m.row("Prometheus (short-term TSDB, rule engine)")
m.ts("Samples ingested/s", [("rate(prometheus_tsdb_head_samples_appended_total[1m])", "samples/s")], 8, 6)
m.ts("Head series", [("prometheus_tsdb_head_series", "series")], 8, 6)
m.ts("Scrape duration by job", [("scrape_duration_seconds", "{{job}}")], 8, 6, unit="s")
m.ts("Rule evaluation duration", [("prometheus_rule_group_last_duration_seconds", "{{rule_group}}")], 8, 6, unit="s")
m.ts("Alert notifications sent / dropped", [("rate(prometheus_notifications_sent_total[5m])", "sent"), ("rate(prometheus_notifications_dropped_total[5m])", "dropped")], 8, 6)
m.ts("TSDB compactions / WAL", [("increase(prometheus_tsdb_compactions_total[1h])", "compactions/h"), ("increase(prometheus_tsdb_compactions_failed_total[1h])", "failed/h")], 8, 6)
m.row("Thanos (long-term history in object storage)", "**Flow:** Prometheus cuts a 2 h block → **sidecar** uploads it to **MinIO** → **compactor** merges/downsamples/applies retention → **store gateway** serves old data → **query** merges fresh + old for Grafana.")
m.stat("Sidecar ↔ Prometheus", "min(thanos_sidecar_prometheus_up)", 4, 4, mappings=OKBAD(1, 0, "OK", "DOWN"), steps=ONE_GOOD)
m.stat("Compactor halted", "max(thanos_compact_halted)", 4, 4, mappings=OKBAD(0, 1, "NO", "HALTED"), steps=ZERO_GOOD)
m.stat("Store endpoints seen by Query", "sum(thanos_store_nodes_grpc_connections{job=\"thanos-query\"})", 4, 4, steps=[{"color": R, "value": None}, {"color": G, "value": 2}], desc="Expect 2: sidecar + store gateway.")
m.stat("Blocks uploaded", "sum(thanos_shipper_uploads_total)", 4, 4, steps=[{"color": B, "value": None}])
m.stat("Upload failures", "sum(thanos_shipper_upload_failures_total) or vector(0)", 4, 4, steps=ZERO_GOOD)
m.stat("Blocks loaded by store", "sum(thanos_bucket_store_blocks_loaded)", 4, 4, steps=[{"color": B, "value": None}])
m.ts("Object-store operations", [("sum by (job, operation) (rate(thanos_objstore_bucket_operations_total[5m]))", "{{job}} {{operation}}")], 12, 6)
m.ts("Object-store failures", [("sum by (job) (increase(thanos_objstore_bucket_operation_failures_total[15m]))", "{{job}}")], 12, 6)
m.ts("Compactor iterations", [("increase(thanos_compact_iterations_total[1h])", "iterations/h")], 12, 6)
m.ts("Thanos Query: store endpoint connections", [("thanos_store_nodes_grpc_connections", "{{store_type}} {{external_labels}}")], 12, 6)
m.row("MinIO and Alertmanager")
m.ts("MinIO capacity", [("minio_cluster_capacity_usable_free_bytes", "free"), ("minio_cluster_capacity_usable_total_bytes", "total")], 12, 6, unit="bytes")
m.ts("Alertmanager notifications", [("sum by (integration) (rate(alertmanager_notifications_total[5m]))", "{{integration}} sent"), ("sum by (integration) (rate(alertmanager_notifications_failed_total[5m]))", "{{integration}} FAILED")], 12, 6)
m.save("monitoring-stack.json")
print("dashboards written:", sorted(os.listdir("dashboards")))
