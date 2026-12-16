// signerd: gRPC (:9090) + REST (:8081) ML-DSA signing service backed by Postgres.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/httpapi"
	"mldsasigner/internal/keywrap"
	"mldsasigner/internal/metrics"
	"mldsasigner/internal/service"
	"mldsasigner/internal/store"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func envBool(k string, d bool) bool {
	v, err := strconv.ParseBool(env(k, ""))
	if err != nil {
		return d
	}
	return v
}

func main() {
	health := flag.Bool("healthcheck", false, "probe /healthz and exit (used by Docker)")
	flag.Parse()
	httpAddr, grpcAddr := env("HTTP_ADDR", ":8081"), env("GRPC_ADDR", ":9090")
	if *health {
		c := http.Client{Timeout: 3 * time.Second}
		r, err := c.Get("http://127.0.0.1" + httpAddr[strings.LastIndex(httpAddr, ":"):] + "/healthz")
		if err != nil || r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}

	maxMsg, _ := strconv.ParseInt(env("MAX_MESSAGE_BYTES", "16777216"), 10, 64)
	cfg := service.Config{MaxMessageBytes: maxMsg, EnforceHashStrength: envBool("ENFORCE_HASH_STRENGTH", true), DemoMode: envBool("DEMO_MODE", true), Version: "1.1.0",
		Environment: env("ENVIRONMENT", "non-production"), TrustFileName: env("TRUST_FILE_NAME", "signing-np.json")}
	cfg.TrustContext = env("TRUST_CONTEXT", "mldsa-signer/"+cfg.Environment+"/v1") // empty env var => default
	minRot, _ := strconv.ParseInt(env("AUTO_ROTATION_MIN_SECONDS", "1"), 10, 64)
	cfg.MinAutoRotationSecs = minRot
	leadS, _ := strconv.ParseInt(env("MIN_PUBLISH_LEAD_SECONDS", "0"), 10, 64)
	cfg.MinPublishLead = time.Duration(leadS) * time.Second
	ttlH, _ := strconv.Atoi(env("TRUST_TTL_HOURS", "168"))
	cfg.TrustTTL = time.Duration(ttlH) * time.Hour

	ctx := context.Background()
	st, err := store.Open(ctx, env("DATABASE_URL", "postgres://signer:signer@localhost:5432/signer?sslmode=disable"))
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	w, src, err := keywrap.LoadOrCreate(os.Getenv("MASTER_KEY_HEX"), env("MASTER_KEY_FILE", "/var/lib/signer/master.key"))
	if err != nil {
		log.Fatalf("master key: %v", err)
	}
	kb := &service.SeedBackend{W: w, Randomized: !envBool("DETERMINISTIC_SIGNING", false)}
	log.Printf("⚠  KEY BACKEND: %s", kb.Name())
	log.Printf("⚠  Private ML-DSA seeds are stored in Postgres, wrapped with a key from %s.", src)
	log.Printf("⚠  This is for DEMOS. For production keep private keys in an HSM/KMS (implement service.KeyBackend).")
	svc := service.New(st, kb, cfg)
	if err := svc.EnsureTrustRoot(ctx); err != nil {
		log.Fatalf("trust root: %v", err)
	}

	rotCtx, stopRot := context.WithCancel(ctx)
	defer stopRot()
	go svc.RunAutoRotation(rotCtx)

	// ---- observability: Prometheus metrics on a SEPARATE port (never exposed through the UI proxy) ----
	metrics.SetBuild(cfg.Version, kb.Name(), cfg.Environment)
	metrics.Reg.MustRegister(metrics.NewDBCollector(svc, st.DB))
	av, _ := strconv.Atoi(env("AUDIT_VERIFY_INTERVAL_SECONDS", "60"))
	go svc.RunAuditVerifier(rotCtx, time.Duration(av)*time.Second)
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", metrics.Handler())
		addr := env("METRICS_ADDR", ":9100")
		log.Printf("metrics listening on %s/metrics", addr)
		log.Print(http.ListenAndServe(addr, mux))
	}()

	// gRPC
	lis, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		log.Fatal(err)
	}
	gs := grpc.NewServer(grpc.MaxRecvMsgSize(int(maxMsg)+(1<<20)), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		actor, addr := "", ""
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if v := md.Get("x-actor"); len(v) > 0 {
				actor = v[0]
			}
		}
		if p, ok := peer.FromContext(ctx); ok {
			addr = p.Addr.String()
			if h, _, err := net.SplitHostPort(addr); err == nil {
				addr = h
			}
		}
		t0 := time.Now()
		resp, err := h(service.WithCaller(ctx, actor, addr), req)
		m := info.FullMethod[strings.LastIndex(info.FullMethod, "/")+1:]
		metrics.GRPCRequests.WithLabelValues(m, status.Code(err).String()).Inc()
		metrics.GRPCDuration.WithLabelValues(m).Observe(time.Since(t0).Seconds())
		return resp, err
	}))
	pb.RegisterSignerServiceServer(gs, svc)
	pb.RegisterAdminServiceServer(gs, svc)
	reflection.Register(gs)
	go func() { log.Printf("gRPC listening on %s", grpcAddr); log.Fatal(gs.Serve(lis)) }()

	// REST
	hs := &http.Server{Addr: httpAddr, Handler: httpapi.New(svc, maxMsg*2+(1<<20)), ReadHeaderTimeout: 10 * time.Second}
	go func() { log.Printf("REST listening on %s", httpAddr); log.Fatal(hs.ListenAndServe()) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("shutting down")
	gs.GracefulStop()
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = hs.Shutdown(c)
}
