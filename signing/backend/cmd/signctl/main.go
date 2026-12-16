// signctl: command-line client for the signing service.
//
//	signctl sign   --key KEY --file big.iso [--hash sha512] [--type FILE] [--reason "CHG-1"]
//	signctl verify --bundle big.iso.mldsa.json --file big.iso
//	signctl config
//	signctl key list | create --id ID [--pending] | rotate --to ID --overlap 24h
//	signctl rotation status | now | auto --every 3s --overlap 6s | manual | halt --reason R | resume
//	signctl trust fetch --out DIR            (signing-np.json + .sig + root key)
//	signctl trust verify --file F --sig S --root ROOT.pem [--min-version N]
//	signctl verify --bundle B --file F --trust F --trust-sig S --root ROOT.pem   (rotation-aware policy)
//
// `sign` streams the file through the chosen hash in constant memory (multi-GB is fine) and
// sends ONLY the digest — the content never leaves your machine — using HashML-DSA.
// `verify` is fully offline: it needs just the bundle and the file.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/mldsa"

	"mldsasigner/internal/trust"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "error: "+f+"\n", a...); os.Exit(1) }

var hashNames = map[string]pb.HashAlgorithm{
	"sha256": pb.HashAlgorithm_SHA2_256, "sha384": pb.HashAlgorithm_SHA2_384, "sha512": pb.HashAlgorithm_SHA2_512, "sha512256": pb.HashAlgorithm_SHA2_512_256,
	"sha3256": pb.HashAlgorithm_SHA3_256, "sha3384": pb.HashAlgorithm_SHA3_384, "sha3512": pb.HashAlgorithm_SHA3_512, "shake128": pb.HashAlgorithm_SHAKE128, "shake256": pb.HashAlgorithm_SHAKE256,
}

func parseHash(s string) pb.HashAlgorithm {
	k := strings.NewReplacer("-", "", "_", "", "/", "").Replace(strings.ToLower(s))
	if h, ok := hashNames[k]; ok {
		return h
	}
	die("unknown hash %q (try sha256 sha384 sha512 sha512-256 sha3-256 sha3-384 sha3-512 shake128 shake256)", s)
	return 0
}

type progress struct {
	r     io.Reader
	n     int64
	total int64
	t0    time.Time
	last  time.Time
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if time.Since(p.last) > 500*time.Millisecond || err == io.EOF {
		p.last = time.Now()
		mb := float64(p.n) / 1e6
		fmt.Fprintf(os.Stderr, "\rhashing %.0f / %.0f MB  (%.0f MB/s)   ", mb, float64(p.total)/1e6, mb/time.Since(p.t0).Seconds())
	}
	return n, err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: signctl sign|verify|config  (use <cmd> -h)")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "sign":
		sign(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	case "config":
		cfg(os.Args[2:])
	case "key":
		keyCmd(os.Args[2:])
	case "trust":
		trustCmd(os.Args[2:])
	case "rotation":
		rotationCmd(os.Args[2:])
	default:
		die("unknown command %q", os.Args[1])
	}
}

func dial(addr, actor string) (*grpc.ClientConn, context.Context) {
	cc, err := grpc.Dial(addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20)))
	if err != nil {
		die("dial %s: %v", addr, err)
	}
	return cc, metadata.AppendToOutgoingContext(context.Background(), "x-actor", actor)
}

func cfg(args []string) {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	addr := fs.String("addr", envOr("SIGNER_ADDR", "localhost:9090"), "gRPC address")
	_ = fs.Parse(args)
	cc, ctx := dial(*addr, "signctl")
	r, err := pb.NewAdminServiceClient(cc).GetConfig(ctx, &pb.GetConfigRequest{})
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("key backend: %s\nmax message: %d bytes\n\nhash                       oid                          bytes  collision-bits\n", r.KeyBackend, r.MaxMessageBytes)
	for _, h := range r.Hashes {
		fmt.Printf("%-26s %-28s %-6d %d\n", h.Name, h.Oid, h.DigestBytes, h.CollisionBits)
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	addr := fs.String("addr", envOr("SIGNER_ADDR", "localhost:9090"), "gRPC address")
	key := fs.String("key", "", "key id (omit = sign with the current primary; recommended, survives rotation)")
	file := fs.String("file", "", "file to sign (required)")
	hashS := fs.String("hash", "sha512", "pre-hash: sha256|sha384|sha512|sha512-256|sha3-256|sha3-384|sha3-512|shake128|shake256")
	typ := fs.String("type", "FILE", "FILE|IMAGE|CERTIFICATE|PUBLIC_KEY|SERVICE|MANIFEST|OTHER")
	name := fs.String("name", "", "target name (default: file name)")
	svc := fs.String("service", "", "target service")
	uri := fs.String("uri", "", "target uri")
	reason := fs.String("reason", "", "justification, e.g. ticket id (audited)")
	ctxS := fs.String("context", "", "FIPS 204 context string (≤255 bytes)")
	actor := fs.String("actor", envOr("USER", "signctl"), "who is asking (audited)")
	out := fs.String("out", "", "bundle output path (default: <file>.mldsa.json)")
	_ = fs.Parse(args)
	if *file == "" {
		die("--file is required")
	}
	ha := parseHash(*hashS)
	h, _ := mldsa.HashFor(ha)
	tt, ok := pb.TargetType_value["TARGET_TYPE_"+strings.ToUpper(*typ)]
	if !ok {
		die("unknown --type %q", *typ)
	}
	f, err := os.Open(*file)
	if err != nil {
		die("%v", err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	digest, n, err := mldsa.DigestReader(h, &progress{r: f, total: fi.Size(), t0: time.Now()})
	if err != nil {
		die("hash: %v", err)
	}
	fmt.Fprintf(os.Stderr, "\n%s = %s\n", h.Name, hex.EncodeToString(digest))
	if *name == "" {
		*name = filepath.Base(*file)
	}
	cc, ctx := dial(*addr, *actor)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := pb.NewSignerServiceClient(cc).Sign(ctx, &pb.SignRequest{KeyId: *key, Mode: pb.SigningMode_SIGNING_MODE_HASH_ML_DSA,
		Target: &pb.Target{Type: pb.TargetType(tt), Name: *name, Service: *svc, Uri: *uri}, Reason: *reason, Context: []byte(*ctxS),
		Input: &pb.SignRequest_Digest{Digest: &pb.Digest{Algorithm: ha, Value: digest, SourceSizeBytes: uint64(n)}}})
	if err != nil {
		die("sign: %v", err)
	}
	for _, w := range resp.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	vm, err := pb.NewSignerServiceClient(cc).GetVerificationMaterial(ctx, &pb.GetVerificationMaterialRequest{SignatureId: resp.Record.SignatureId})
	if err != nil {
		die("verification material: %v", err)
	}
	if *out == "" {
		*out = *file + ".mldsa.json"
	}
	if err := os.WriteFile(*out, []byte(vm.BundleJson), 0o644); err != nil {
		die("%v", err)
	}
	fmt.Printf("signed  %s  with key %s  (audit seq %d)\nbundle  %s\nverify  signctl verify --bundle %s --file %s\n", resp.Record.SignatureId, resp.Record.KeyId, resp.Record.AuditSeq, *out, *out, *file)
}

type bundle struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"keyId"`
	PublicKeyB64 string `json:"publicKeyB64"`
	KeyState     string `json:"keyStateAtExport"`
	Signature    *struct {
		ID            string `json:"id"`
		ValueB64      string `json:"valueB64"`
		Mode          string `json:"mode"`
		HashAlgorithm string `json:"hashAlgorithm"`
		DigestHex     string `json:"digestHex"`
		ContextHex    string `json:"contextHex"`
		CreatedAt     string `json:"createdAt"`
	} `json:"signature"`
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	bp := fs.String("bundle", "", "bundle JSON from `sign` or the UI")
	file := fs.String("file", "", "the file to check")
	tf := fs.String("trust", "", "signing-<env>.json: also apply rotation/revocation policy")
	ts := fs.String("trust-sig", "", "detached signature of the trust document (default: <trust>.sig)")
	root := fs.String("root", "", "pinned trust-root public key (PEM)")
	minV := fs.Int64("min-version", 0, "highest trust_version you already accepted (rollback protection)")
	reqCtx := fs.Bool("require-context", true, "require the signature context to equal the trust document's default")
	_ = fs.Parse(args)
	raw, err := os.ReadFile(*bp)
	if err != nil {
		die("%v", err)
	}
	var b bundle
	if err := json.Unmarshal(raw, &b); err != nil || b.Signature == nil {
		die("not a signature bundle")
	}
	p, ok := mldsa.ParamsByName(b.Algorithm)
	if !ok {
		die("unknown algorithm %s", b.Algorithm)
	}
	pk, _ := base64.StdEncoding.DecodeString(b.PublicKeyB64)
	sig, _ := base64.StdEncoding.DecodeString(b.Signature.ValueB64)
	ctxB, _ := hex.DecodeString(b.Signature.ContextHex)
	var valid bool
	switch b.Signature.Mode {
	case "SIGNING_MODE_HASH_ML_DSA":
		h, ok := mldsa.HashByName(b.Signature.HashAlgorithm)
		if !ok {
			die("unknown hash %s", b.Signature.HashAlgorithm)
		}
		f, err := os.Open(*file)
		if err != nil {
			die("%v", err)
		}
		defer f.Close()
		fi, _ := f.Stat()
		d, _, err := mldsa.DigestReader(h, &progress{r: f, total: fi.Size(), t0: time.Now()})
		if err != nil {
			die("%v", err)
		}
		fmt.Fprintln(os.Stderr)
		if hex.EncodeToString(d) != b.Signature.DigestHex {
			fmt.Printf("INVALID: file digest %s != signed digest %s\n", hex.EncodeToString(d), b.Signature.DigestHex)
			os.Exit(1)
		}
		valid = p.VerifyHash(pk, ctxB, h, d, sig)
	default:
		msg, err := os.ReadFile(*file)
		if err != nil {
			die("%v", err)
		}
		valid = p.VerifyPure(pk, msg, ctxB, sig)
	}
	if !valid {
		fmt.Println("INVALID signature")
		os.Exit(1)
	}
	fmt.Printf("CRYPTO VALID  %s signature %s by key %s (key state at export: %s)\n", b.Algorithm, b.Signature.ID, b.KeyID, b.KeyState)
	if *tf == "" {
		fmt.Println("Reminder: this only proves the math. Add --trust/--root to apply key rotation & revocation policy,")
		fmt.Println("and pin the public key / trust root out-of-band.")
		return
	}
	if *ts == "" {
		*ts = *tf + ".sig"
	}
	rawT, e1 := os.ReadFile(*tf)
	sigT, e2 := os.ReadFile(*ts)
	rootPEM, e3 := os.ReadFile(*root)
	if e1 != nil || e2 != nil || e3 != nil {
		die("cannot read trust files: %v %v %v", e1, e2, e3)
	}
	tb, err := trust.VerifyBundle(rawT, sigT, string(rootPEM), time.Now(), *minV)
	if err != nil {
		die("trust document: %v", err)
	}
	at, _ := time.Parse(time.RFC3339Nano, b.Signature.CreatedAt)
	ph := ""
	if b.Signature.Mode == "SIGNING_MODE_HASH_ML_DSA" {
		ph = b.Signature.HashAlgorithm
	}
	ctxStr := string(ctxB)
	dec := tb.Check(b.KeyID, at, ph, ctxStr, *reqCtx)
	fmt.Printf("trust document v%d (%s, primary %s)\n%s\n", tb.TrustVersion, tb.Environment, tb.PrimaryKeyID, dec)
	if !dec.Allowed {
		os.Exit(1)
	}
}

// ---- key management ------------------------------------------------------------------------

func keyCmd(args []string) {
	if len(args) == 0 {
		die("usage: signctl key list | create | rotate")
	}
	fs := flag.NewFlagSet("key "+args[0], flag.ExitOnError)
	addr := fs.String("addr", envOr("SIGNER_ADDR", "localhost:9090"), "gRPC address")
	actor := fs.String("actor", envOr("USER", "signctl"), "who is asking (audited)")
	id := fs.String("id", "", "create: key id, e.g. proj-myteam-non-production-2026-02")
	param := fs.String("param", "65", "create: 44|65|87")
	pending := fs.Bool("pending", false, "create: publish only (cannot sign until rotated in)")
	label := fs.String("label", "", "create: label")
	to := fs.String("to", "", "rotate: key id to promote (must be pending)")
	overlap := fs.Duration("overlap", 24*time.Hour, "rotate: how long the old primary may keep signing")
	reason := fs.String("reason", "", "rotate: reason (audited)")
	_ = fs.Parse(args[1:])
	cc, ctx := dial(*addr, *actor)
	adm := pb.NewAdminServiceClient(cc)
	switch args[0] {
	case "list":
		r, err := adm.ListKeys(ctx, &pb.ListKeysRequest{})
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("%-40s %-10s %-9s %-8s %s\n", "KEY", "ALG", "STATE", "PRIMARY", "SIGNING WINDOW")
		for _, k := range r.Keys {
			w := "—"
			if k.SigningNotBefore != nil {
				w = k.SigningNotBefore.AsTime().Format("2006-01-02 15:04") + " → "
				if k.SigningNotAfter != nil {
					w += k.SigningNotAfter.AsTime().Format("2006-01-02 15:04")
				} else {
					w += "open"
				}
			}
			p := ""
			if k.IsPrimary {
				p = "★"
			}
			fmt.Printf("%-40s %-10s %-9s %-8s %s\n", k.KeyId, strings.TrimPrefix(k.ParameterSet.String(), "ML_DSA_"), strings.TrimPrefix(k.State.String(), "KEY_STATE_"), p, w)
		}
	case "create":
		ps := map[string]pb.ParameterSet{"44": pb.ParameterSet_ML_DSA_44, "65": pb.ParameterSet_ML_DSA_65, "87": pb.ParameterSet_ML_DSA_87}[*param]
		r, err := adm.CreateKey(ctx, &pb.CreateKeyRequest{KeyId: *id, ParameterSet: ps, Label: *label, Pending: *pending})
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("created %s  state=%s  fingerprint=%s\n", r.Key.KeyId, strings.TrimPrefix(r.Key.State.String(), "KEY_STATE_"), r.Key.FingerprintSha256)
	case "rotate":
		if *to == "" {
			die("--to is required")
		}
		r, err := adm.RotateKey(ctx, &pb.RotateKeyRequest{NewKeyId: *to, OverlapSeconds: int64(overlap.Seconds()), Reason: *reason})
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("primary is now %s (trust_version %d)\n", r.NewPrimary.KeyId, r.TrustVersion)
		if r.PreviousPrimary != nil {
			fmt.Printf("previous primary %s may keep signing until %s, then is verify-only\n", r.PreviousPrimary.KeyId, r.PreviousPrimary.SigningNotAfter.AsTime().Format(time.RFC3339))
		}
	default:
		die("unknown key command %q", args[0])
	}
}

// ---- trust document ------------------------------------------------------------------------

func trustCmd(args []string) {
	if len(args) == 0 {
		die("usage: signctl trust fetch | verify")
	}
	fs := flag.NewFlagSet("trust "+args[0], flag.ExitOnError)
	addr := fs.String("addr", envOr("SIGNER_ADDR", "localhost:9090"), "gRPC address")
	out := fs.String("out", ".", "fetch: output directory")
	file := fs.String("file", "", "verify: trust document")
	sigF := fs.String("sig", "", "verify: detached signature (default <file>.sig)")
	root := fs.String("root", "", "verify: pinned trust-root public key PEM")
	minV := fs.Int64("min-version", 0, "verify: highest trust_version already accepted")
	consumer := fs.String("consumer", envOr("SIGNCTL_CONSUMER", ""), "fetch: name this verifier so the service can tell whether it has caught up (e.g. ci-runner)")
	prevF := fs.String("previous", "", "verify: the previously trusted trust document, to check continuity (no deleted keys, no un-revoking)")
	_ = fs.Parse(args[1:])
	switch args[0] {
	case "fetch":
		cc, ctx := dial(*addr, "signctl")
		if *consumer != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "x-consumer", *consumer)
		}
		r, err := pb.NewAdminServiceClient(cc).GetTrustBundle(ctx, &pb.GetTrustBundleRequest{})
		if err != nil {
			die("%v", err)
		}
		_ = os.MkdirAll(*out, 0o755)
		fp := filepath.Join(*out, r.FileName)
		for p, b := range map[string][]byte{fp: []byte(r.BundleJson), fp + ".sig": r.Signature, filepath.Join(*out, "trust-root.pub.pem"): []byte(r.RootPublicKeyPem)} {
			if err := os.WriteFile(p, b, 0o644); err != nil {
				die("%v", err)
			}
		}
		fmt.Printf("wrote %s, %s.sig, trust-root.pub.pem  (trust_version %d)\n", fp, fp, r.TrustVersion)
		fmt.Printf("trust-root fingerprint: %s\n", r.RootFingerprintSha256)
		if *consumer != "" {
			fmt.Printf("recorded as verifier %q holding trust_version %d\n", *consumer, r.TrustVersion)
		} else {
			fmt.Println("tip: add --consumer <name> so the service can tell you when every verifier has the next key")
		}
		fmt.Println("PIN that fingerprint out-of-band the first time; a root key fetched from the same place as the file proves nothing.")
	case "verify":
		if *sigF == "" {
			*sigF = *file + ".sig"
		}
		raw, e1 := os.ReadFile(*file)
		sig, e2 := os.ReadFile(*sigF)
		rp, e3 := os.ReadFile(*root)
		if e1 != nil || e2 != nil || e3 != nil {
			die("cannot read inputs: %v %v %v", e1, e2, e3)
		}
		b, err := trust.VerifyBundle(raw, sig, string(rp), time.Now(), *minV)
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("OK  trust_version %d  env=%s  primary=%s  expires %s\n", b.TrustVersion, b.Environment, b.PrimaryKeyID, b.ExpiresAt.Format(time.RFC3339))
		if *prevF != "" {
			pr, err := os.ReadFile(*prevF)
			if err != nil {
				die("%v", err)
			}
			var pb trust.Bundle
			if err := json.Unmarshal(pr, &pb); err != nil {
				die("previous document: %v", err)
			}
			c := trust.CheckContinuity(&pb, b)
			for _, w := range c.Warnings {
				fmt.Println("  ! " + w)
			}
			if !c.OK() {
				for _, v := range c.Violations {
					fmt.Println("  ✘ " + v)
				}
				die("CONTINUITY BROKEN against %s — do not accept this bundle", *prevF)
			}
			fmt.Printf("continuity OK vs trust_version %d: nothing deleted, nothing un-revoked, no signing window reopened\n", pb.TrustVersion)
		}
		fmt.Printf("record trust_version %d as your new --min-version\n", b.TrustVersion)
		for _, k := range b.Keys {
			fmt.Printf("  %-40s %-9s signing=%v\n", k.KeyID, k.State, k.SigningEnabled)
		}
	default:
		die("unknown trust command %q", args[0])
	}
}

// ---- rotation control ----------------------------------------------------------------------

func rotationCmd(args []string) {
	if len(args) == 0 {
		die("usage: signctl rotation status | now | auto --every 24h | manual | halt --reason R | resume")
	}
	fs := flag.NewFlagSet("rotation "+args[0], flag.ExitOnError)
	addr := fs.String("addr", envOr("SIGNER_ADDR", "localhost:9090"), "gRPC address")
	actor := fs.String("actor", envOr("USER", "signctl"), "who is asking (audited)")
	every := fs.Duration("every", 90*24*time.Hour, "auto: interval, e.g. 3s, 15m, 24h")
	overlap := fs.Duration("overlap", 24*time.Hour, "auto/now: how long the old primary keeps signing")
	reason := fs.String("reason", "", "halt/now: reason (audited)")
	_ = fs.Parse(args[1:])
	cc, ctx := dial(*addr, *actor)
	adm := pb.NewAdminServiceClient(cc)
	show := func(r *pb.RotationStatus, err error) {
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("mode      %s", r.Policy.Mode)
		if r.Policy.Mode == "auto" {
			fmt.Printf(" (every %ds, overlap %ds)", r.Policy.IntervalSeconds, r.Policy.OverlapSeconds)
		}
		fmt.Printf("\nprimary   %s\npending   %d\n", r.PrimaryKeyId, r.PendingCount)
		switch {
		case r.Halted:
			fmt.Printf("HALTED    by %s: %s  (signing continues; rotation is frozen)\n", r.HaltedBy, r.HaltedReason)
		case r.NextRotationAt != nil:
			fmt.Printf("next      %s (in %.0fs)\n", r.NextRotationAt.AsTime().Format(time.RFC3339), time.Until(r.NextRotationAt.AsTime()).Seconds())
		}
	}
	switch args[0] {
	case "status":
		show(adm.GetRotationStatus(ctx, &pb.GetRotationStatusRequest{}))
	case "auto":
		show(adm.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{Policy: &pb.RotationPolicy{Mode: "auto", IntervalSeconds: int64(every.Seconds()), OverlapSeconds: int64(overlap.Seconds())}}))
	case "manual":
		cur, err := adm.GetRotationStatus(ctx, &pb.GetRotationStatusRequest{})
		if err != nil {
			die("%v", err)
		}
		cur.Policy.Mode = "manual"
		show(adm.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{Policy: cur.Policy}))
	case "halt":
		show(adm.HaltRotation(ctx, &pb.HaltRotationRequest{Reason: *reason}))
	case "resume":
		show(adm.ResumeRotation(ctx, &pb.ResumeRotationRequest{}))
	case "now":
		r, err := adm.RotateNow(ctx, &pb.RotateNowRequest{OverlapSeconds: int64(overlap.Seconds()), Reason: *reason})
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("rotated: primary is now %s (trust_version %d)\n", r.NewPrimary.KeyId, r.TrustVersion)
	default:
		die("unknown rotation command %q", args[0])
	}
}
