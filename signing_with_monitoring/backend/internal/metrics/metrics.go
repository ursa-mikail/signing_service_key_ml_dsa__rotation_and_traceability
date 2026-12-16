// Package metrics defines every Prometheus metric the signing service exports.
// Two kinds:
//   - in-process counters/histograms, recorded where things happen (sign, verify, HTTP, gRPC, rotation, trust);
//   - a scrape-time DBCollector that reads TRUE totals/state from Postgres (keys by state, rotation status,
//     trust version, audit counts…) so they survive restarts and can't drift.
package metrics

import (
	"database/sql"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var Reg = prometheus.NewRegistry()

const ns = "signer"

func counterVec(name, help string, labels ...string) *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: name, Help: help}, labels)
	Reg.MustRegister(c)
	return c
}
func gauge(name, help string) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: name, Help: help})
	Reg.MustRegister(g)
	return g
}
func gaugeVec(name, help string, labels ...string) *prometheus.GaugeVec {
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: ns, Name: name, Help: help}, labels)
	Reg.MustRegister(g)
	return g
}
func histVec(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
	h := prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns, Name: name, Help: help, Buckets: buckets}, labels)
	Reg.MustRegister(h)
	return h
}

var (
	latBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}
	sizeBucket = prometheus.ExponentialBuckets(256, 4, 10) // 256 B … 64 MiB

	// ---- signing / verification (RED) ----
	SignRequests    = counterVec("sign_requests_total", "Sign calls by mode, pre-hash, target type and outcome (success|rejected|error).", "mode", "hash", "target_type", "outcome")
	SignRejections  = counterVec("sign_rejections_total", "Rejected Sign calls by reason (weak_hash, key_pending, key_retired, key_revoked, no_primary, too_large, cannot_unwrap, invalid, other).", "reason")
	SignDuration    = histVec("sign_duration_seconds", "End-to-end Sign latency inside the service.", latBuckets, "mode", "outcome")
	SignSourceBytes = counterVec("sign_source_bytes_total", "Bytes of content covered by signatures (the original size, even when only a digest was sent).", "mode")
	SignMsgBytes    = histVec("sign_message_bytes", "Size of content uploaded to the server for signing (Pure mode / server-side hashing).", sizeBucket, "mode")
	SignWarnings    = counterVec("sign_warnings_total", "Sign calls that returned a warning (e.g. key is RETIRING).", "kind")
	SelfVerifyFails = counterVec("sign_self_verify_failures_total", "Fresh signatures that failed the service's own verification. MUST stay 0.")
	UnwrapFailures  = counterVec("key_unwrap_failures_total", "Private-key unwrap failures (wrong MASTER_KEY_HEX or corrupted row). MUST stay 0.")
	VerifyRequests  = counterVec("verify_requests_total", "Verify calls by result (trusted|untrusted|invalid).", "result")
	VMRequests      = counterVec("verification_material_requests_total", "GetVerificationMaterial calls by kind (key|signature).", "kind")

	// ---- transport ----
	HTTPRequests = counterVec("http_requests_total", "REST requests.", "route", "method", "status")
	HTTPDuration = histVec("http_request_duration_seconds", "REST latency.", latBuckets, "route")
	HTTPInFlight = gauge("http_in_flight_requests", "REST requests currently being served.")
	GRPCRequests = counterVec("grpc_requests_total", "gRPC calls.", "method", "code")
	GRPCDuration = histVec("grpc_request_duration_seconds", "gRPC latency.", latBuckets, "method")

	// ---- rotation / trust (event-driven part) ----
	RotationsTotal   = counterVec("rotations_total", "Rotation attempts by trigger (auto|manual) and outcome (success|halted|lead_time|failed).", "trigger", "outcome")
	TrustFetches     = counterVec("trust_bundle_fetches_total", "Trust bundle downloads.")
	TrustGenDuration = histVec("trust_bundle_generate_duration_seconds", "Time to build and sign the trust bundle.", latBuckets)
	TrustBytes       = gauge("trust_bundle_size_bytes", "Size of the last generated trust bundle.")
	TrustLastFetch   = gauge("trust_bundle_last_fetch_timestamp_seconds", "Unix time of the last trust bundle download (verifiers stopped fetching if this goes stale).")
	TrustTTL         = gauge("trust_bundle_ttl_seconds", "Validity window stamped on each fetched bundle (verifiers fail closed afterwards).")

	// ---- audit chain verifier (background) ----
	AuditChainValid    = gauge("audit_chain_valid", "1 if the last full hash-chain verification passed, 0 if it found tampering. Alert on 0.")
	AuditChainEvents   = gauge("audit_chain_events_checked", "Events covered by the last chain verification.")
	AuditChainDuration = gauge("audit_chain_verify_duration_seconds", "How long the last chain verification took (grows with the log).")
	AuditChainLast     = gauge("audit_chain_last_verified_timestamp_seconds", "Unix time of the last chain verification (stale = the verifier job stopped).")

	// ---- posture ----
	BuildInfo = gaugeVec("build_info", "Static build/posture info (value is always 1).", "version", "go_version", "key_backend", "environment")
)

func init() {
	Reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, s := range []string{"success"} { // pre-create so rate() works from the first scrape
		RotationsTotal.WithLabelValues("auto", s)
		RotationsTotal.WithLabelValues("manual", s)
	}
	SelfVerifyFails.WithLabelValues()
	UnwrapFailures.WithLabelValues()
	TrustFetches.WithLabelValues()
}

func SetBuild(version, keyBackend, env string) {
	BuildInfo.Reset()
	BuildInfo.WithLabelValues(version, runtime.Version(), keyBackend, env).Set(1)
}

// RejectReason maps a rejected Sign error message to a small, bounded label set.
func RejectReason(code, msg string) string {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "collision strength"):
		return "weak_hash"
	case strings.Contains(m, "is pending"):
		return "key_pending"
	case strings.Contains(m, "retired"):
		return "key_retired"
	case strings.Contains(m, "revoked"):
		return "key_revoked"
	case strings.Contains(m, "no primary"):
		return "no_primary"
	case strings.Contains(m, "capped") || strings.Contains(m, "larger than") || strings.Contains(m, "too big"):
		return "too_large"
	case strings.Contains(m, "cannot unwrap"):
		return "cannot_unwrap"
	case strings.Contains(m, "not found"):
		return "key_not_found"
	case code == "InvalidArgument":
		return "invalid"
	}
	return "other"
}

// Handler serves /metrics for the custom registry.
func Handler() http.Handler { return promhttp.HandlerFor(Reg, promhttp.HandlerOpts{Registry: Reg}) }

// ---------------------------------------------------------------------------------------------------
// DBCollector: accurate state read at scrape time (cached, so Prometheus scrapes can't hammer Postgres)

type Snapshot struct {
	KeysByState      map[string]int64 // PENDING ACTIVE RETIRING RETIRED REVOKED
	PrimaryKeyID     string
	PrimaryAlgorithm string
	PrimaryAgeSecs   float64
	RotationMode     string
	RotationHalted   bool
	IntervalSecs     float64
	OverlapSecs      float64
	NextRotationUnix float64 // 0 = none
	LastRotationUnix float64
	TrustVersion     float64
	TrustKeys        float64
	AuditByAction    map[string]int64
	AuditHeadSeq     float64
	SignaturesByMode map[string]int64
	SignaturesByKey  map[string]int64 // only the primary + retiring keys (bounded)
}

type Snapshotter interface {
	Snapshot() (*Snapshot, error)
}

type DBCollector struct {
	Src   Snapshotter
	DB    *sql.DB
	TTL   time.Duration
	mu    sync.Mutex
	at    time.Time
	snap  *Snapshot
	fails float64

	keys, primary, primAge, noPrimary, rotMode, rotHalted, rotInterval, rotOverlap, rotNext, rotLast,
	trustVer, trustKeys, audit, auditHead, sigs, sigsKey, dbUp, dbPing, scrapeErr *prometheus.Desc
	poolOpen, poolInUse, poolIdle, poolWait, poolWaitDur *prometheus.Desc
}

func NewDBCollector(src Snapshotter, db *sql.DB) *DBCollector {
	d := func(n, h string, l ...string) *prometheus.Desc { return prometheus.NewDesc(ns+"_"+n, h, l, nil) }
	return &DBCollector{Src: src, DB: db, TTL: 5 * time.Second,
		keys:        d("keys", "Keys by EFFECTIVE state.", "state"),
		primary:     d("primary_key_info", "The current primary signing key (value 1).", "key_id", "algorithm"),
		primAge:     d("primary_key_age_seconds", "Seconds since the current primary started signing."),
		noPrimary:   d("no_primary_key", "1 if there is no primary key (Sign without key_id fails)."),
		rotMode:     d("rotation_mode", "Rotation mode (1 for the active mode).", "mode"),
		rotHalted:   d("rotation_halted", "1 if key rotation is HALTED."),
		rotInterval: d("rotation_interval_seconds", "Automatic rotation interval."),
		rotOverlap:  d("rotation_overlap_seconds", "Overlap during which a retiring key still signs."),
		rotNext:     d("next_rotation_timestamp_seconds", "Unix time of the next automatic rotation (0 = none scheduled)."),
		rotLast:     d("last_rotation_timestamp_seconds", "Unix time of the last rotation."),
		trustVer:    d("trust_version", "Current trust bundle version (monotonic; changes only on key/state/primary actions)."),
		trustKeys:   d("trust_bundle_keys", "Keys listed in the trust bundle."),
		audit:       d("audit_events_total", "Audit events by action (true total from the database).", "action"),
		auditHead:   d("audit_head_seq", "Sequence number of the newest audit event."),
		sigs:        d("signatures_total", "Signatures stored, by mode (true total from the database).", "mode"),
		sigsKey:     d("signatures_by_key_total", "Signatures per key (primary and retiring keys only, to bound cardinality).", "key_id"),
		dbUp:        d("db_up", "1 if Postgres answered a ping."),
		dbPing:      d("db_ping_seconds", "Postgres ping latency."),
		scrapeErr:   d("observability_snapshot_failures_total", "Failed state snapshots (database errors at scrape time)."),
		poolOpen:    d("db_pool_open_connections", "Open connections in the Go pool."),
		poolInUse:   d("db_pool_in_use_connections", "Connections in use."),
		poolIdle:    d("db_pool_idle_connections", "Idle connections."),
		poolWait:    d("db_pool_wait_count_total", "Times a request had to wait for a free connection."),
		poolWaitDur: d("db_pool_wait_seconds_total", "Total time spent waiting for a free connection."),
	}
}

func (c *DBCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{c.keys, c.primary, c.primAge, c.noPrimary, c.rotMode, c.rotHalted, c.rotInterval, c.rotOverlap, c.rotNext, c.rotLast,
		c.trustVer, c.trustKeys, c.audit, c.auditHead, c.sigs, c.sigsKey, c.dbUp, c.dbPing, c.scrapeErr, c.poolOpen, c.poolInUse, c.poolIdle, c.poolWait, c.poolWaitDur} {
		ch <- d
	}
}

func (c *DBCollector) Collect(ch chan<- prometheus.Metric) {
	g, cv := prometheus.GaugeValue, prometheus.CounterValue
	// DB liveness + pool (always fresh, cheap)
	t0 := time.Now()
	up := 1.0
	if err := c.DB.Ping(); err != nil {
		up = 0
	}
	ch <- prometheus.MustNewConstMetric(c.dbUp, g, up)
	ch <- prometheus.MustNewConstMetric(c.dbPing, g, time.Since(t0).Seconds())
	st := c.DB.Stats()
	ch <- prometheus.MustNewConstMetric(c.poolOpen, g, float64(st.OpenConnections))
	ch <- prometheus.MustNewConstMetric(c.poolInUse, g, float64(st.InUse))
	ch <- prometheus.MustNewConstMetric(c.poolIdle, g, float64(st.Idle))
	ch <- prometheus.MustNewConstMetric(c.poolWait, cv, float64(st.WaitCount))
	ch <- prometheus.MustNewConstMetric(c.poolWaitDur, cv, st.WaitDuration.Seconds())

	c.mu.Lock()
	if c.snap == nil || time.Since(c.at) > c.TTL {
		if s, err := c.Src.Snapshot(); err == nil {
			c.snap, c.at = s, time.Now()
		} else {
			c.fails++
		}
	}
	s, fails := c.snap, c.fails
	c.mu.Unlock()
	ch <- prometheus.MustNewConstMetric(c.scrapeErr, cv, fails)
	if s == nil {
		return
	}
	for _, st := range []string{"PENDING", "ACTIVE", "RETIRING", "RETIRED", "REVOKED"} {
		ch <- prometheus.MustNewConstMetric(c.keys, g, float64(s.KeysByState[st]), st)
	}
	if s.PrimaryKeyID != "" {
		ch <- prometheus.MustNewConstMetric(c.primary, g, 1, s.PrimaryKeyID, s.PrimaryAlgorithm)
		ch <- prometheus.MustNewConstMetric(c.primAge, g, s.PrimaryAgeSecs)
		ch <- prometheus.MustNewConstMetric(c.noPrimary, g, 0)
	} else {
		ch <- prometheus.MustNewConstMetric(c.noPrimary, g, 1)
	}
	for _, m := range []string{"manual", "auto"} {
		v := 0.0
		if s.RotationMode == m {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.rotMode, g, v, m)
	}
	h := 0.0
	if s.RotationHalted {
		h = 1
	}
	ch <- prometheus.MustNewConstMetric(c.rotHalted, g, h)
	ch <- prometheus.MustNewConstMetric(c.rotInterval, g, s.IntervalSecs)
	ch <- prometheus.MustNewConstMetric(c.rotOverlap, g, s.OverlapSecs)
	ch <- prometheus.MustNewConstMetric(c.rotNext, g, s.NextRotationUnix)
	ch <- prometheus.MustNewConstMetric(c.rotLast, g, s.LastRotationUnix)
	ch <- prometheus.MustNewConstMetric(c.trustVer, g, s.TrustVersion)
	ch <- prometheus.MustNewConstMetric(c.trustKeys, g, s.TrustKeys)
	for a, n := range s.AuditByAction {
		ch <- prometheus.MustNewConstMetric(c.audit, cv, float64(n), a)
	}
	ch <- prometheus.MustNewConstMetric(c.auditHead, g, s.AuditHeadSeq)
	for m, n := range s.SignaturesByMode {
		ch <- prometheus.MustNewConstMetric(c.sigs, cv, float64(n), m)
	}
	for k, n := range s.SignaturesByKey {
		ch <- prometheus.MustNewConstMetric(c.sigsKey, cv, float64(n), k)
	}
}
