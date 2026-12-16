// Package httpapi is a thin JSON/REST face over the same Service the gRPC server uses.
// Bodies are protobuf-JSON (camelCase, enums as strings, bytes as base64).
package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/metrics"
	"mldsasigner/internal/service"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var mo = protojson.MarshalOptions{EmitUnpopulated: true, UseEnumNumbers: false}
var uo = protojson.UnmarshalOptions{DiscardUnknown: false}

func httpCode(c codes.Code) int {
	switch c {
	case codes.OK:
		return 200
	case codes.InvalidArgument, codes.OutOfRange:
		return 400
	case codes.NotFound:
		return 404
	case codes.AlreadyExists, codes.Aborted:
		return 409
	case codes.FailedPrecondition:
		return 412
	case codes.PermissionDenied:
		return 403
	case codes.Unauthenticated:
		return 401
	case codes.ResourceExhausted:
		return 429
	case codes.Unimplemented:
		return 501
	case codes.Unavailable:
		return 503
	}
	return 500
}

func writeErr(w http.ResponseWriter, err error) {
	st, _ := status.FromError(err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpCode(st.Code()))
	_ = json.NewEncoder(w).Encode(map[string]any{"code": st.Code().String(), "message": st.Message()})
}

func writeMsg(w http.ResponseWriter, m proto.Message, err error) {
	if err != nil {
		writeErr(w, err)
		return
	}
	b, _ := mo.Marshal(m)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func readMsg(r *http.Request, m proto.Message, limit int64) error {
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, limit))
	if err != nil {
		return status.Error(codes.InvalidArgument, "request body too large or unreadable: "+err.Error())
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	if err := uo.Unmarshal(b, m); err != nil {
		return status.Error(codes.InvalidArgument, "bad JSON: "+err.Error())
	}
	return nil
}

func qint(r *http.Request, k string) int64 {
	v, _ := strconv.ParseInt(r.URL.Query().Get(k), 10, 64)
	return v
}
func enumQ[T ~int32](r *http.Request, k string, m map[string]int32) T {
	return T(m[r.URL.Query().Get(k)])
}

func New(svc *service.Service, maxBody int64) http.Handler {
	mux := http.NewServeMux()
	h := func(method, path string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				writeErr(w, status.Error(codes.Unimplemented, "use "+method))
				return
			}
			f(w, r)
		})
	}
	h("GET", "/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	h("GET", "/v1/config", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.GetConfig(r.Context(), &pb.GetConfigRequest{})
		writeMsg(w, m, err)
	})
	// ---- core API (mirrors SignerService)
	h("POST", "/v1/sign", func(w http.ResponseWriter, r *http.Request) {
		var q pb.SignRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.Sign(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("GET", "/v1/verification-material", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.GetVerificationMaterial(r.Context(), &pb.GetVerificationMaterialRequest{KeyId: r.URL.Query().Get("keyId"), SignatureId: r.URL.Query().Get("signatureId")})
		writeMsg(w, m, err)
	})
	// ---- admin API
	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			m, err := svc.ListKeys(r.Context(), &pb.ListKeysRequest{Limit: int32(qint(r, "limit")), Light: r.URL.Query().Get("light") == "true"})
			writeMsg(w, m, err)
		case "POST":
			var q pb.CreateKeyRequest
			if err := readMsg(r, &q, maxBody); err != nil {
				writeErr(w, err)
				return
			}
			m, err := svc.CreateKey(r.Context(), &q)
			writeMsg(w, m, err)
		default:
			writeErr(w, status.Error(codes.Unimplemented, "GET or POST"))
		}
	})
	h("POST", "/v1/keys/state", func(w http.ResponseWriter, r *http.Request) {
		var q pb.SetKeyStateRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.SetKeyState(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("POST", "/v1/keys/rotate", func(w http.ResponseWriter, r *http.Request) {
		var q pb.RotateKeyRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.RotateKey(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("GET", "/v1/rotation", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.GetRotationStatus(r.Context(), &pb.GetRotationStatusRequest{})
		writeMsg(w, m, err)
	})
	h("POST", "/v1/rotation/policy", func(w http.ResponseWriter, r *http.Request) {
		var q pb.SetRotationPolicyRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.SetRotationPolicy(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("POST", "/v1/rotation/halt", func(w http.ResponseWriter, r *http.Request) {
		var q pb.HaltRotationRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.HaltRotation(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("POST", "/v1/rotation/resume", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.ResumeRotation(r.Context(), &pb.ResumeRotationRequest{})
		writeMsg(w, m, err)
	})
	h("POST", "/v1/keys/rotate-now", func(w http.ResponseWriter, r *http.Request) {
		q := pb.RotateNowRequest{OverlapSeconds: -1}
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.RotateNow(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("GET", "/v1/trust-bundle", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.GetTrustBundle(r.Context(), &pb.GetTrustBundleRequest{})
		writeMsg(w, m, err)
	})
	h("GET", "/v1/signatures", func(w http.ResponseWriter, r *http.Request) {
		q := &pb.ListSignaturesRequest{KeyId: r.URL.Query().Get("keyId"), SignatureId: r.URL.Query().Get("signatureId"), Actor: r.URL.Query().Get("actor"),
			TargetNameContains: r.URL.Query().Get("q"), Limit: int32(qint(r, "limit")), BeforeSeq: qint(r, "beforeSeq"),
			TargetType: enumQ[pb.TargetType](r, "targetType", pb.TargetType_value)}
		if dh := r.URL.Query().Get("digest"); dh != "" {
			b, err := hex.DecodeString(dh)
			if err != nil {
				writeErr(w, status.Error(codes.InvalidArgument, "digest must be hex"))
				return
			}
			q.Digest = b
		}
		m, err := svc.ListSignatures(r.Context(), q)
		writeMsg(w, m, err)
	})
	h("POST", "/v1/verify", func(w http.ResponseWriter, r *http.Request) {
		var q pb.VerifyRequest
		if err := readMsg(r, &q, maxBody); err != nil {
			writeErr(w, err)
			return
		}
		m, err := svc.Verify(r.Context(), &q)
		writeMsg(w, m, err)
	})
	h("GET", "/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		q := &pb.ListAuditEventsRequest{Action: r.URL.Query().Get("action"), Actor: r.URL.Query().Get("actor"), SubjectId: r.URL.Query().Get("subjectId"),
			Limit: int32(qint(r, "limit")), BeforeSeq: qint(r, "beforeSeq")}
		m, err := svc.ListAuditEvents(r.Context(), q)
		writeMsg(w, m, err)
	})
	h("POST", "/v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.VerifyAuditChain(r.Context(), &pb.VerifyAuditChainRequest{})
		writeMsg(w, m, err)
	})
	h("POST", "/v1/demo/seed", func(w http.ResponseWriter, r *http.Request) {
		m, err := svc.SeedDemo(r.Context(), &pb.SeedDemoRequest{})
		writeMsg(w, m, err)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := r.RemoteAddr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			addr = h
		}
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			addr = strings.TrimSpace(strings.Split(xf, ",")[0])
		}
		ctx := service.WithCaller(r.Context(), r.Header.Get("X-Actor"), addr)
		route := r.URL.Path
		if !knownRoutes[route] {
			route = "other" // bounded cardinality: never label with arbitrary client paths
		}
		sw := &statusWriter{ResponseWriter: w, code: 200}
		metrics.HTTPInFlight.Inc()
		t0 := time.Now()
		mux.ServeHTTP(sw, r.WithContext(ctx))
		metrics.HTTPInFlight.Dec()
		metrics.HTTPDuration.WithLabelValues(route).Observe(time.Since(t0).Seconds())
		metrics.HTTPRequests.WithLabelValues(route, r.Method, strconv.Itoa(sw.code)).Inc()
	})
}

var knownRoutes = map[string]bool{"/healthz": true, "/v1/config": true, "/v1/sign": true, "/v1/verification-material": true, "/v1/keys": true, "/v1/keys/state": true,
	"/v1/keys/rotate": true, "/v1/keys/rotate-now": true, "/v1/rotation": true, "/v1/rotation/policy": true, "/v1/rotation/halt": true, "/v1/rotation/resume": true,
	"/v1/trust-bundle": true, "/v1/signatures": true, "/v1/verify": true, "/v1/audit": true, "/v1/audit/verify": true, "/v1/demo/seed": true}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }
