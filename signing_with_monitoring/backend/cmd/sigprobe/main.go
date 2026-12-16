// sigprobe: a synthetic end-to-end canary for the signing service.
//
// Every PROBE_INTERVAL it behaves like a real client AND a real verifier:
//
//	sign      Sign a tiny message with the current primary (no key_id), like a caller that survives rotation
//	verify    ask the service to verify it (valid AND trusted)
//	material  fetch verification material and verify the signature OFFLINE with the exported public key
//	trust     fetch the trust bundle, verify its signature against a PINNED root, check expiry margin,
//	          rollback (trust_version), continuity vs the previous bundle, and that the key that just signed
//	          is allowed by the bundle's windows
//
// It exports probe_* metrics. It also receives Alertmanager webhooks (/alerts) and logs them.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"
	"mldsasigner/internal/trust"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var (
	reg       = prometheus.NewRegistry()
	stepOK    = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "probe_step_success", Help: "1 if the step passed in the last run."}, []string{"step"})
	stepDur   = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "probe_step_duration_seconds", Help: "Duration of the step in the last run."}, []string{"step"})
	stepHist  = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "probe_step_duration_histogram_seconds", Help: "Step durations.", Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}}, []string{"step"})
	runs      = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "probe_runs_total", Help: "Probe runs by outcome."}, []string{"outcome"})
	lastOK    = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_last_success_timestamp_seconds", Help: "Unix time of the last fully successful run."})
	expiresIn = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_trust_bundle_expires_in_seconds", Help: "Validity margin of the last fetched trust bundle."})
	trustVer  = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_trust_version", Help: "trust_version seen by the probe."})
	contOK    = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_trust_continuity_ok", Help: "1 if the newest bundle is a legal successor of the previous one (nothing deleted, nothing un-revoked, no window reopened)."})
	rootChg   = prometheus.NewCounter(prometheus.CounterOpts{Name: "probe_trust_root_changed_total", Help: "Times the trust root differed from the pinned one. MUST stay 0."})
	signerOK  = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_signing_key_allowed_by_bundle", Help: "1 if the key that just signed is allowed by the trust bundle (window, state, revocation)."})
	primMatch = prometheus.NewGauge(prometheus.GaugeOpts{Name: "probe_primary_matches_signing_key", Help: "1 if the key that signed is the bundle's primary (briefly 0 during a rotation is normal)."})
	alertsRx  = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "probe_alerts_received_total", Help: "Alertmanager webhook notifications received."}, []string{"alertname", "status", "severity"})
)

func init() {
	reg.MustRegister(stepOK, stepDur, stepHist, runs, lastOK, expiresIn, trustVer, contOK, rootChg, signerOK, primMatch, alertsRx,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
}

type prober struct {
	adm       pb.AdminServiceClient
	sig       pb.SignerServiceClient
	mu        sync.Mutex
	rootPEM   string
	minVer    int64
	last      *trust.Bundle
	lastKeyID string
}

func (p *prober) step(name string, f func(ctx context.Context) error) bool {
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "x-actor", "sigprobe"), 10*time.Second)
	defer cancel()
	t0 := time.Now()
	err := f(ctx)
	d := time.Since(t0).Seconds()
	stepDur.WithLabelValues(name).Set(d)
	stepHist.WithLabelValues(name).Observe(d)
	if err != nil {
		stepOK.WithLabelValues(name).Set(0)
		log.Printf("probe %-8s FAIL: %v", name, err)
		return false
	}
	stepOK.WithLabelValues(name).Set(1)
	return true
}

func (p *prober) cycle() {
	msg := []byte("sigprobe canary " + time.Now().UTC().Format(time.RFC3339Nano))
	var rec *pb.SignatureRecord
	ok := true

	ok = p.step("sign", func(ctx context.Context) error {
		r, err := p.sig.Sign(ctx, &pb.SignRequest{Mode: pb.SigningMode_SIGNING_MODE_PURE, Input: &pb.SignRequest_Message{Message: msg},
			Target: &pb.Target{Type: pb.TargetType_TARGET_TYPE_OTHER, Name: "synthetic-canary"}, Reason: "synthetic probe (sigprobe)"})
		if err != nil {
			return err
		}
		rec = r.Record
		return nil
	}) && ok
	if rec != nil {
		ok = p.step("verify", func(ctx context.Context) error {
			r, err := p.adm.Verify(ctx, &pb.VerifyRequest{SignatureId: rec.SignatureId, Input: &pb.VerifyRequest_Message{Message: msg}})
			if err != nil {
				return err
			}
			if !r.Valid || !r.Trusted {
				return fmt.Errorf("service says valid=%v trusted=%v: %s", r.Valid, r.Trusted, r.Detail)
			}
			return nil
		}) && ok
		ok = p.step("material", func(ctx context.Context) error {
			vm, err := p.sig.GetVerificationMaterial(ctx, &pb.GetVerificationMaterialRequest{SignatureId: rec.SignatureId})
			if err != nil {
				return err
			}
			var b struct {
				Algorithm    string `json:"algorithm"`
				PublicKeyB64 string `json:"publicKeyB64"`
			}
			if err := json.Unmarshal([]byte(vm.BundleJson), &b); err != nil {
				return err
			}
			prm, found := mldsa.ParamsByName(b.Algorithm)
			if !found {
				return fmt.Errorf("unknown algorithm %q", b.Algorithm)
			}
			pk, _ := base64.StdEncoding.DecodeString(b.PublicKeyB64)
			// independent of the service's own Verify RPC: pure ML-DSA verify in this process
			if !prm.VerifyPure(pk, msg, nil, rec.Signature) {
				return fmt.Errorf("OFFLINE verification of the signature FAILED")
			}
			return nil
		}) && ok
	}
	ok = p.step("trust", func(ctx context.Context) error { return p.checkTrust(ctx, rec) }) && ok

	if ok {
		runs.WithLabelValues("success").Inc()
		lastOK.Set(float64(time.Now().Unix()))
	} else {
		runs.WithLabelValues("failure").Inc()
	}
}

func (p *prober) checkTrust(ctx context.Context, rec *pb.SignatureRecord) error {
	r, err := p.adm.GetTrustBundle(ctx, &pb.GetTrustBundleRequest{})
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rootPEM == "" {
		p.rootPEM = r.RootPublicKeyPem // trust-on-first-use; production pins PROBE_ROOT_PEM_FILE
		log.Printf("trust root pinned (TOFU): %s", r.RootFingerprintSha256)
	} else if p.rootPEM != r.RootPublicKeyPem {
		rootChg.Inc()
		return fmt.Errorf("trust root CHANGED (fingerprint now %s)", r.RootFingerprintSha256)
	}
	b, err := trust.VerifyBundle([]byte(r.BundleJson), r.Signature, p.rootPEM, time.Now(), p.minVer)
	if err != nil {
		return err
	}
	p.minVer = b.TrustVersion
	trustVer.Set(float64(b.TrustVersion))
	expiresIn.Set(time.Until(b.ExpiresAt).Seconds())
	if p.last != nil {
		c := trust.CheckContinuity(p.last, b)
		if c.OK() {
			contOK.Set(1)
		} else {
			contOK.Set(0)
			return fmt.Errorf("trust bundle continuity broken: %v", c.Violations)
		}
	} else {
		contOK.Set(1)
	}
	p.last = b
	if rec != nil {
		d := b.Check(rec.KeyId, rec.CreatedAt.AsTime(), "", "", false)
		if d.Allowed {
			signerOK.Set(1)
		} else {
			signerOK.Set(0)
			return fmt.Errorf("the key that just signed is NOT allowed by the trust bundle: %v", d.Reasons)
		}
		if b.PrimaryKeyID == rec.KeyId {
			primMatch.Set(1)
		} else {
			primMatch.Set(0)
		}
	}
	return nil
}

func main() {
	addr := env("SIGNER_ADDR", "backend:9090")
	every, err := time.ParseDuration(env("PROBE_INTERVAL", "15s"))
	if err != nil {
		log.Fatal(err)
	}
	cc, err := grpc.Dial(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	p := &prober{adm: pb.NewAdminServiceClient(cc), sig: pb.NewSignerServiceClient(cc)}
	if f := os.Getenv("PROBE_ROOT_PEM_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		p.rootPEM = string(b)
		log.Printf("trust root pinned from %s", f)
	}
	for _, s := range []string{"sign", "verify", "material", "trust"} {
		stepOK.WithLabelValues(s).Set(0)
	}
	runs.WithLabelValues("success")
	runs.WithLabelValues("failure")

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("/alerts", func(w http.ResponseWriter, r *http.Request) { // Alertmanager webhook receiver
		var body struct {
			Alerts []struct {
				Status      string            `json:"status"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"alerts"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		for _, a := range body.Alerts {
			alertsRx.WithLabelValues(a.Labels["alertname"], a.Status, a.Labels["severity"]).Inc()
			log.Printf("ALERT %-8s %-34s severity=%s — %s", a.Status, a.Labels["alertname"], a.Labels["severity"], a.Annotations["summary"])
		}
	})
	go func() { log.Fatal(http.ListenAndServe(env("LISTEN", ":9101"), mux)) }()

	log.Printf("sigprobe: probing %s every %s", addr, every)
	_ = strconv.Itoa
	p.cycle()
	for range time.Tick(every) {
		p.cycle()
	}
}
