# ML-DSA Signer — Observability edition

> **This edition adds a full monitoring stack** (Prometheus + Thanos + MinIO + Alertmanager + Grafana + exporters + an end-to-end canary) to the signing service. Jump to **[§15 Observability](#15-observability-prometheus--thanos--grafana)** for the architecture diagram and, in **[§15.5](#155-security--compliance-what-exactly-is-monitored)**, the complete list of monitored parameters with their security/compliance purpose. `./up core` starts the signer alone.

A small, auditable **post-quantum signing service**: ML-DSA (FIPS 204) keys, a two-call signing API, a guided web UI, a CLI that handles multi-GB files, and a tamper-evident audit trail. Go + Postgres + React, started with one word.

```
./up        # build + start everything, prints the localhost URLs
./down      # stop (data kept)
./clean     # stop and delete ALL data + images
```

> ⚠️ **Demo key storage.** Private ML-DSA keys are stored **in Postgres** (AES-256-GCM-wrapped seeds) so the demo runs with nothing but Docker. **Production signing keys belong in an HSM/KMS.** The code has one seam for that — [`KeyBackend`](backend/internal/service/backend.go) — see [Moving keys to an HSM](#moving-keys-to-an-hsm).

---

## Contents
1. [Quick start](#1-quick-start) · 2. [Guided tour](#2-guided-tour-first-10-minutes) · 3. [Architecture](#3-architecture) · 4. [Which mode? Which hash?](#4-which-mode-which-hash) · 5. [What exactly is signed](#5-what-exactly-is-signed) · 6. [API](#6-api) · 7. [Verifying elsewhere](#7-verifying-elsewhere-offline) · 8. [Tracking & audit](#8-tracking--audit) · 9. [Key rotation & continuity](#9-key-rotation--signature-service-continuity) · 10. [The state machine, made visual](#10-the-state-machine-made-visual) · 11. [Configuration](#11-configuration) · 12. [Layout & tests](#12-project-layout--tests) · 13. [Production checklist](#13-production-checklist) · 14. [Troubleshooting](#14-troubleshooting) · 15. [Observability](#15-observability-prometheus--thanos--grafana)

---

## 1. Quick start

**You need:** Docker (with Compose v2) and a Unix-like shell (macOS, Linux, WSL, Git Bash). Nothing else — no Go, no Node.

| Step | Command | What happens |
|---|---|---|
| 1 | `./up` | Builds 3 images, starts Postgres → backend → UI, waits until healthy. First run takes a few minutes. |
| 2 | open **http://localhost:8480** | The UI opens on *Start here*. |
| 3 | click **Load demo data** | Creates a key and four signatures so every page has content. |
| 4 | `./down` | Stops containers. Keys, signatures and audit log are kept. |
| 5 | `./clean` | Deletes volumes and built images. Asks you to type `delete`. |

Ports (all bound to `127.0.0.1`; change in `.env`):

| Service | URL | Notes |
|---|---|---|
| **Web UI** | http://localhost:8480 | start here |
| REST API | http://localhost:8481 | `curl localhost:8481/v1/config` |
| gRPC API | `localhost:8482` | reflection on: `grpcurl -plaintext localhost:8482 list` |
| Postgres | `localhost:8483` | user / password / db: `signer` |
| Signer metrics | http://localhost:8484/metrics | Prometheus text format |
| **Grafana** | http://localhost:8493 | dashboards (no login in the demo) |
| Prometheus | http://localhost:8490 | targets · rules · alerts |
| Thanos Query | http://localhost:8491 | fresh + long-term history |
| Alertmanager | http://localhost:8492 | firing alerts (`./mldsa alerts`) |
| MinIO console | http://localhost:8494 | Thanos object store (demo login `minioadmin`/`minioadmin`) |

On Windows (Git Bash/WSL installed) type `up`, `down`, `clean` (the `.cmd` wrappers). Other commands: `./mldsa status` · `./mldsa logs [service]` · `./mldsa smoke` (30-second end-to-end check) · `./mldsa cli …` ([CLI](#the-cli-for-multi-gb-files)) · `make up|down|clean` is the same thing.

---

## 2. Guided tour (first 10 minutes)

```mermaid
flowchart LR
    A["1 · Create a key<br/><b>Keys</b>"] --> B["2 · Sign a target<br/><b>Sign</b>"]
    B --> C["3 · Hand out verification<br/>material<br/><b>Signatures</b>"]
    C --> D["4 · Verify<br/><b>Verify</b> or <code>signctl</code>"]
    B -.every action.-> E[("Audit trail<br/>hash-chained")]
    A -.-> E
    D -.-> E
```

**Step 1 — Create a key (Keys).** Choose a parameter set. **ML-DSA-65 is the sensible default.**

| Set | NIST category | Public key | Signature | λ (collision target) |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1,312 B | 2,420 B | 128 |
| **ML-DSA-65** | 3 | 1,952 B | 3,309 B | 192 |
| ML-DSA-87 | 5 | 2,592 B | 4,627 B | 256 |

Copy the public-key **fingerprint** somewhere other people can check it. That fingerprint is your root of trust.

**Step 2 — Sign (Sign).** Four short sections:
1. *What* — target type (**file, image, certificate, public key, service statement, manifest, other**), a name you'll be able to search for, optional target service, URI and labels.
2. *Content* — pick a file (hashed **in your browser**), paste a digest you already have (`sha512sum`, `docker inspect`…), or paste text/PEM. Services get a small form that builds a canonical JSON statement.
3. *How* — key, mode and hash. A **recommendation box explains its reasoning**; options that would be unsafe or impossible are disabled.
4. *Review* — the **byte ribbon** shows the exact message `M′` the key will sign. Press the button; big files show a progress bar.

**Step 3 — Verification material (Signatures).** Click any row: you get the public key (PEM), the signature, the hash OID, the exact `M′`, human notes ("key was revoked after signing"…) and a self-contained **bundle JSON** to download.

**Step 4 — Verify (Verify).** Just drop the file (or paste text / a PEM certificate). The browser hashes it locally with every hash algorithm in use, the service **looks up which signatures cover that exact content**, and each match is verified and shown as VALID / INVALID with who signed it, when, why and for which service. No match means it was never signed here or has changed by even one byte. Only digests are sent for HashML-DSA signatures. (A “check against a specific signature” fallback is under the result.)

**Then look at Audit trail** and press **Verify hash chain**. When you are ready for rotation, read [§9](#9-key-rotation--signature-service-continuity), open **Rotation** (live graph, manual / automatic / halt) and **Trust bundle** (the state machine and a verifier simulator); [§10](#10-the-state-machine-made-visual) explains the logic.

---

## 3. Architecture

```mermaid
flowchart TB
    subgraph Browser
      UI["React UI<br/>streams file → hash<br/>(hash-wasm / noble)"]
    end
    subgraph Host["docker compose"]
      NG["nginx :8480<br/>static + /api proxy"]
      subgraph BE["backend (Go)"]
        REST["REST :8481<br/>JSON gateway"]
        GRPC["gRPC :8482<br/>SignerService · AdminService"]
        SVC["service layer<br/>validation · policy · audit"]
        KB["KeyBackend<br/>(demo: wrapped seed in Postgres)"]
        MLDSA["ML-DSA + HashML-DSA<br/>cloudflare/circl"]
      end
      PG[("Postgres :8483<br/>keys · signatures<br/>audit_events (append-only,<br/>hash-chained)")]
    end
    CLI["signctl<br/>(./mldsa cli)"]
    UI --> NG --> REST
    CLI --> GRPC
    REST --> SVC
    GRPC --> SVC
    SVC --> KB --> MLDSA
    SVC --> PG
```

REST and gRPC are two faces of **one** service object, so there is one code path, one policy, one audit trail.

### Signing sequence

```mermaid
sequenceDiagram
    participant U as User / UI
    participant API as Sign (REST or gRPC)
    participant P as Policy
    participant K as KeyBackend
    participant DB as Postgres
    U->>U: hash file locally (streaming, any size)
    U->>API: SignRequest {key, target, mode, digest, context, reason}
    API->>P: validate target · key ACTIVE · size caps · hash strength ≥ λ
    alt rejected
        P-->>DB: audit SIGN_REJECTED (why, who, what)
        P-->>U: error with a fix-it message
    else accepted
        P->>K: build M′ and sign
        K-->>P: signature
        P->>P: self-verify before release
        P->>DB: one transaction: signature row + audit SIGN_SUCCEEDED (+ hash link)
        P-->>U: signature_id, signature, M′, audit seq
    end
```

---

## 4. Which mode? Which hash?

ML-DSA has two ways to sign. Both are in FIPS 204.

| | **Pure ML-DSA** (Alg. 2/3) | **HashML-DSA** (Alg. 4/5) |
|---|---|---|
| Signs | the entire message | an OID + the digest of the message |
| Upload | whole content (capped, default 16 MiB) | **only the digest** (32–64 bytes) |
| Multi-GB | ✘ | ✔ — hash streams client-side |
| Pre-hash to trust | none | yes — pick a strong one |
| Verifier support | widest | newer; verifier must implement HashML-DSA |
| Use for | certificates, public keys, service/release statements, manifests, anything small | disk/container images, archives, installers, large files, content that must not leave the client |

```mermaid
flowchart TD
    S([What are you signing?]) --> Q1{Do you only have<br/>a digest?}
    Q1 -- yes --> H[HashML-DSA]
    Q1 -- no --> Q2{Bigger than 16 MiB?}
    Q2 -- yes --> H
    Q2 -- no --> Q3{Small object that<br/>IS the thing attested?<br/>cert · key · statement · ≤1 MiB}
    Q3 -- yes --> P[Pure ML-DSA]
    Q3 -- no --> H
    H --> HS["SHA-512 (default)<br/>or SHA3-512 / SHA-384 …"]
```

The UI makes this decision for you and shows why; you can override it.

### Choosing the hash (dropdown)

| Hash | Digest | Collision strength | OK for | In-browser speed* |
|---|---|---|---|---|
| SHA-256 | 32 B | 128 | ML-DSA-44 | ~270 MB/s (wasm) |
| SHA-384 | 48 B | 192 | 44, 65 | ~300 MB/s (wasm) |
| **SHA-512 ← default** | 64 B | 256 | 44, 65, 87 | **~340 MB/s (wasm)** |
| SHA-512/256 | 32 B | 128 | 44 | slow (JS) |
| SHA3-256 | 32 B | 128 | 44 | ~160 MB/s (wasm) |
| SHA3-384 | 48 B | 192 | 44, 65 | ~160 MB/s (wasm) |
| SHA3-512 | 64 B | 256 | 44, 65, 87 | ~160 MB/s (wasm) |
| SHAKE128 (256-bit out) | 32 B | 128 | 44 | ~15 MB/s (JS) |
| SHAKE256 (512-bit out) | 64 B | 256 | 44, 65, 87 | ~15 MB/s (JS) |

\*Measured in Node on one machine; browsers vary. **Policy:** the service enforces the FIPS 204 §5.4 guidance that the pre-hash should offer at least **λ bits of collision strength** for the key's parameter set; weaker choices are greyed out in the UI and rejected by the API (`ENFORCE_HASH_STRENGTH=false` to relax).

### Advice for multi-GB blobs
* **Hash where the data lives.** Browser: any file size works (8 MiB chunks, constant memory, progress + cancel). Terminal: `./mldsa cli sign` — native speed (≈200 MB/s for SHA3-512 on the test box).
* **Prefer SHA-512** — fastest in browsers, ≥256-bit collision strength, valid for every parameter set. Use SHA3-512 if your policy requires SHA-3. Avoid SHAKE in the browser for GB-scale files.
* **Record the size** (`source_size_bytes`) — it is audited and shown beside the digest.
* **Use a context string** (e.g. `release-approval`) so a signature made for one purpose cannot be replayed for another.

---

## 5. What exactly is signed

ML-DSA never signs your bytes directly — it signs a *message representative* `M′`. The UI draws it for you:

```
Pure ML-DSA (FIPS 204 Alg. 2)
┌──────┬──────────┬───────────────┬──────────────────────────────┐
│ 0x00 │ len(ctx) │  ctx (≤255 B) │  your message (whole thing)  │
└──────┴──────────┴───────────────┴──────────────────────────────┘

HashML-DSA (FIPS 204 Alg. 4)
┌──────┬──────────┬───────────────┬─────────────────────┬─────────────────┐
│ 0x01 │ len(ctx) │  ctx (≤255 B) │  DER(OID of hash)   │  PH(message)    │
└──────┴──────────┴───────────────┴─────────────────────┴─────────────────┘
                                     11 bytes, e.g.        32 or 64 bytes
                                     06 09 60 86 48 01 65 03 04 02 03  (SHA-512)
```

* The first byte (`0x00` vs `0x01`) domain-separates the two modes: a HashML-DSA signature **never** verifies as a pure signature (unit-tested).
* The hash **OID is inside `M′`**, so a digest can't be re-interpreted under a different hash of the same length (also unit-tested: SHA-256 vs SHA3-256 vs SHA-512/256 vs SHAKE128).
* Hash OIDs: SHA-256 `2.16.840.1.101.3.4.2.1` · SHA-384 `.2` · SHA-512 `.3` · SHA-512/256 `.6` · SHA3-256 `.8` · SHA3-384 `.9` · SHA3-512 `.10` · SHAKE128 `.11` · SHAKE256 `.12`.
* Algorithm OIDs: ML-DSA-44 `2.16.840.1.101.3.4.3.17` · -65 `.18` · -87 `.19`.
* Certificates and public keys are normalised first (**PEM → DER**) so the same object always yields the same signed bytes. Certificates must parse as X.509 or are rejected.

---

## 6. API

The contract is [`proto/signer/v1/signer.proto`](proto/signer/v1/signer.proto). The two core RPCs:

```proto
service SignerService {
  rpc Sign(SignRequest) returns (SignResponse);
  rpc GetVerificationMaterial(GetVerificationMaterialRequest) returns (GetVerificationMaterialResponse);
}
```

`AdminService` adds what the UI and CLI need: `GetConfig`, `CreateKey`, `ListKeys`, `RotateKey`, `RotateNow`, `GetRotationStatus`, `SetRotationPolicy`, `HaltRotation`, `ResumeRotation`, `GetTrustBundle`, `SetKeyState` (retire/revoke), `ListSignatures`, `Verify`, `ListAuditEvents`, `VerifyAuditChain`, `SeedDemo`.

**`SignRequest`** — `key_id` (**optional: empty = current primary, recommended**), `target {type, name, uri, service, labels}`, `mode`, one of `message` | `digest {algorithm, value, source_size_bytes}`, `hash_algorithm` (HashML-DSA + `message`: server hashes), `context`, `reason`, `request_id`.
**`SignResponse`** — a `SignatureRecord` (id, key, mode, hash, digest, target, actor, time, signature, `audit_seq`), for HashML-DSA the exact `m_prime`, and `warnings` (e.g. *key is RETIRING*).
**`GetVerificationMaterialRequest`** — exactly one of `key_id` (just the key) or `signature_id` (key **and** everything needed to verify that signature).

### gRPC

```bash
grpcurl -plaintext localhost:8482 list
grpcurl -plaintext -H 'x-actor: alice@example.com' -d '{
  "key_id": "key_…",
  "target": {"type": "TARGET_TYPE_IMAGE", "name": "app.img", "service": "edge-gw"},
  "mode": "SIGNING_MODE_HASH_ML_DSA",
  "digest": {"algorithm": "SHA2_512", "value": "<base64 of the 64-byte digest>", "source_size_bytes": 3221225472},
  "context": "cmVsZWFzZS1hcHByb3ZhbA==", "reason": "CHG-1042"
}' localhost:8482 signer.v1.SignerService/Sign

grpcurl -plaintext -d '{"signature_id":"sig_…"}' localhost:8482 signer.v1.SignerService/GetVerificationMaterial
```

### REST (same operations, protobuf-JSON: camelCase, enums as strings, bytes as base64)

```bash
B=http://localhost:8481
KEY=$(curl -s -XPOST $B/v1/keys -d '{"parameterSet":"ML_DSA_65","label":"demo"}' | grep -o 'key_[0-9a-f]*' | head -1)

# small object → Pure ML-DSA            (message = base64("hello"))
curl -s -XPOST $B/v1/sign -H 'X-Actor: alice@example.com' -d '{
  "keyId":"'$KEY'","mode":"SIGNING_MODE_PURE","message":"aGVsbG8=",
  "target":{"type":"TARGET_TYPE_OTHER","name":"hello"},"reason":"docs"}'

# big file → digest only (HashML-DSA + SHA-512)
D=$(sha512sum big.iso | cut -d' ' -f1 | xxd -r -p | base64 -w0)
curl -s -XPOST $B/v1/sign -d '{
  "keyId":"'$KEY'","mode":"SIGNING_MODE_HASH_ML_DSA",
  "digest":{"algorithm":"SHA2_512","value":"'$D'","sourceSizeBytes":"'$(stat -c%s big.iso)'"},
  "target":{"type":"TARGET_TYPE_FILE","name":"big.iso"}}'

curl -s "$B/v1/verification-material?signatureId=sig_…"
```

| REST | RPC |
|---|---|
| `POST /v1/sign` | `SignerService.Sign` |
| `GET /v1/verification-material?keyId=\|signatureId=` | `SignerService.GetVerificationMaterial` |
| `GET /v1/config` · `GET/POST /v1/keys` · `POST /v1/keys/state` | `GetConfig` · `ListKeys`/`CreateKey` · `SetKeyState` |
| `POST /v1/keys/rotate` | `RotateKey` (promote pending → primary, start overlap) |
| `GET /v1/trust-bundle` | `GetTrustBundle` (signed `signing-<env>.json`) |
| `GET /v1/signatures` (filters: `q`, `keyId`, `targetType`, `actor`, **`digest=<hex>`**) · `POST /v1/verify` | `ListSignatures` · `Verify` |
| `GET /v1/audit` · `POST /v1/audit/verify` | `ListAuditEvents` · `VerifyAuditChain` |

**Who is calling?** Send `X-Actor: <identity>` (REST) or `x-actor` metadata (gRPC); it's recorded with every event. **This is a demo identity — it is not authentication.** Put mTLS/OIDC in front for real use.

**Errors** map to gRPC codes / HTTP status: `InvalidArgument`/400 (bad input), `NotFound`/404, `FailedPrecondition`/412 (revoked key, weak hash).

### The CLI (for multi-GB files)

```bash
./mldsa cli config                                              # hashes, limits, key backend
./mldsa cli sign   --file ./big.iso --hash sha512 \            # no --key = current primary
                   --type IMAGE --service edge-gw --reason CHG-1042 --context release-approval
./mldsa cli verify --bundle big.iso.mldsa.json --file ./big.iso  # fully offline
```
`key list|create|rotate` and `trust fetch|verify` cover [rotation](#9-key-rotation--signature-service-continuity). `sign` streams the file through the hash (constant memory, progress shown), sends **only the digest**, then writes `big.iso.mldsa.json`.

---

## 7. Verifying elsewhere (offline)

Trust comes from the **public key you pinned**, not from this service. Anyone can verify with just the bundle (or the pieces in it):

```mermaid
flowchart LR
    F[file] --> HSH["hash with the bundle's<br/>hashAlgorithm"]
    HSH --> CMP{"digest ==<br/>bundle.digestHex ?"}
    CMP -- no --> BAD([INVALID])
    CMP -- yes --> MP["M′ = 01‖len(ctx)‖ctx‖DER(OID)‖digest"]
    PK["public key<br/>(pinned, fingerprint checked)"] --> V
    SIG[signature] --> V
    MP --> V["ML-DSA.Verify_internal(pk, M′, σ)"]
    V --> OK([VALID])
```

* **`signctl verify --bundle … --file …`** does exactly this (and reports the key's state at export).
* **Pure signatures:** run standard `ML-DSA.Verify(pk, message, ctx, σ)` over the original bytes.
* **HashML-DSA:** you need an implementation of FIPS 204 Alg. 5 (or `Verify_internal` over the `M′` printed in the bundle as `mPrimeHex`).
* The bundle also carries the public key as **SPKI PEM** (algorithm OID, parameters absent — the RFC 9881 style encoding used by recent OpenSSL), plus the raw key as base64.
* **Revocation/retirement is not baked into a signature.** Check the key's state (`GetVerificationMaterial` notes it) before trusting new decisions on old signatures.

---

## 8. Tracking & audit

Every state-changing and trust-relevant action writes an event, **including rejections**:

| Action | When |
|---|---|
| `KEY_CREATED` · `KEY_RETIRED` · `KEY_REVOKED` | key lifecycle (revocation requires a reason) |
| `SIGN_SUCCEEDED` | who, which key, target (type/name/uri/service), mode, hash, digest, size, context, reason, request id, signature hash |
| `SIGN_REJECTED` | same context + *why* (weak hash, revoked key, too large, bad certificate…) |
| `VERIFICATION_MATERIAL_FETCHED` · `VERIFY_CALLED` | who looked at what |
| `AUDIT_CHAIN_VERIFIED` | who checked integrity, and the head hash at that time |

Each event commits to the one before it:

```mermaid
flowchart LR
    G["genesis<br/>0x00…00"] --> E1
    subgraph E1["event 1"]
      d1["actor · action · subject<br/>details · time"]
      h1["hash₁ = SHA256(genesis ‖ fields)"]
    end
    E1 --> E2
    subgraph E2["event 2"]
      d2["…"]
      h2["hash₂ = SHA256(hash₁ ‖ fields)"]
    end
    E2 --> E3
    subgraph E3["event 3"]
      d3["…"]
      h3["hash₃ = SHA256(hash₂ ‖ fields)"]
    end
```

* **Append-only in the database:** triggers reject `UPDATE`/`DELETE`/`TRUNCATE` on `audit_events` and `signatures`.
* **Tamper-evident even if those are bypassed:** *Verify hash chain* (UI, `POST /v1/audit/verify`) recomputes every hash and checks sequence continuity. Edited row → "stored hash does not match"; deleted row → "sequence gap"; both name the first bad `seq`.
* **Serialised writers:** appends take a Postgres advisory lock, so concurrent signers still produce a single linear chain; the signature row and its audit event commit **atomically**.
* **Anchor it.** A chain inside the same database can be rewritten wholesale by someone with full DB control. Periodically store the **head hash** (shown after each verification) somewhere else — a ticket, a transparency log, a WORM bucket. `Audit trail → Export NDJSON` gives you the events.

Try breaking it (superuser, to bypass the trigger):

```bash
docker compose exec postgres psql -U signer -c "ALTER TABLE audit_events DISABLE TRIGGER audit_no_mutation" \
  -c "UPDATE audit_events SET actor='mallory' WHERE seq=2"
# UI → Audit trail → Verify hash chain  →  "BROKEN at event #2"
```

---

## 9. Key rotation & signature-service continuity

**The promise:** you can replace the signing key at any time — scheduled or emergency — **without stopping signing and without invalidating anything already signed.**

Four ideas make that true:

| Idea | What it means | Why it gives continuity |
|---|---|---|
| **One primary key** | `Sign` with an **empty `key_id`** signs with whichever key is the primary *right now*. | Callers never hard-code a key, so a rotation needs **zero client changes**. |
| **Publish before use** | The next key is created as **Pending** and appears in the signed trust bundle *before* it signs anything. | Every verifier already trusts it on cutover day. No "unknown key" failures. |
| **Overlap window** | At rotation the old key becomes **Retiring**: it may keep signing until `signing_not_after`. | In-flight CI jobs and callers that pinned the old key finish normally; they get a warning telling them to switch. |
| **Never delete** | Old keys stay in the bundle as **Retired** (verify-only), forever. | Every signature ever made stays verifiable. |

### Key states

```mermaid
stateDiagram-v2
    [*] --> Active: first key ever (auto-primary)
    [*] --> Pending: every later key
    Pending --> Active: RotateKey (becomes ★ primary)
    Active --> Retiring: a newer key is promoted<br/>(overlap window starts)
    Retiring --> Retired: overlap ends<br/>(automatic, or "End overlap now")
    Active --> Retired: manual retire
    Pending --> Retired: discard unused key
    Active --> Revoked: revoke + reason
    Retiring --> Revoked
    Retired --> Revoked
    Pending --> Revoked
    Retired --> [*]: signatures stay valid, key listed forever
```

| State | Signs? | Verifies old signatures? | In the trust bundle as |
|---|---|---|---|
| **Pending** | ✘ (rejected with a clear message) | n/a, never signed | `pending`, `signing_enabled:false` |
| **Active** (★ primary) | ✔ | ✔ | `active`, `signing_enabled:true`, `primary_key_id` |
| **Retiring** | ✔ until `signing_not_after`, with a warning | ✔ | `retiring`, `signing_enabled:true` |
| **Retired** | ✘ | ✔ **indefinitely** | `retired`, `signing_not_after` set |
| **Revoked** | ✘ | only signatures made **before `compromise_window_start`** | `revoked` + reason + window |

> A Retiring key whose `signing_not_after` has passed is reported as Retired automatically — no cron job needed.

### Timeline of a routine rotation

```mermaid
gantt
    title Routine rotation: signing never stops
    dateFormat  YYYY-MM-DD HH:mm
    axisFormat  %d %b
    section Key 2026-01
    Primary (signing)         :done,    a1, 2026-01-01 00:00, 2026-02-01 00:00
    Retiring (overlap, still signs) :active, a2, 2026-02-01 00:00, 2026-02-02 00:00
    Retired (verify-only, forever)  :         a3, 2026-02-02 00:00, 2026-03-01 00:00
    section Key 2026-02
    Pending (published, not signing) :         b1, 2026-01-25 00:00, 2026-02-01 00:00
    Primary (signing)         :active,  b2, 2026-02-01 00:00, 2026-03-01 00:00
```

### What happens at cutover

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator
    participant S as Signing service
    participant V as Verifiers (CI, services)
    participant C as Callers (key_id omitted)
    Op->>S: CreateKey 2026-02 (pending)
    S-->>V: trust bundle v6 now lists 2026-02 as pending
    Note over V: verifiers cache v6 BEFORE cutover
    C->>S: Sign (no key_id)
    S-->>C: signed by 2026-01 (primary)
    Op->>S: RotateKey 2026-02, overlap 24h
    Note over S: ONE transaction: 02→Active/primary, 01→Retiring,<br/>trust_version 6→7, audit KEY_ROTATED
    C->>S: Sign (no key_id)
    S-->>C: signed by 2026-02 — no client change
    C->>S: Sign (key_id = 2026-01, pinned)
    S-->>C: signed + warning "RETIRING, switch to primary"
    S-->>V: trust bundle v7: 02 active★, 01 retiring until +24h
    Note over S: +24h: 01 is Retired automatically (verify-only)
    V->>V: artifact signed by 01 last week → still TRUSTED (inside 01's signing window)
```

### Rotation control: see it, then choose manual, automatic or halt

Open **Rotation** in the UI. Everything about the key lifecycle is on one screen, in plain language:

![Live rotation page: banner, lifecycle counts and timeline](docs/rotation-auto.png)

*(Captured with automatic rotation every 3 seconds.)* Read it top to bottom:

1. **The banner** says in a sentence what is happening *right now*: which key is signing, which key is waiting, and when the next rotation happens (a live countdown). If rotation is halted it turns red and says who halted it and why.
2. **The flow strip** counts keys per state: Pending → Primary → Retiring → Retired (and Revoked from any state).
3. **The timeline** has one lane per key and a moving **NOW** line. Every key walks down the same staircase: hatched blue *Pending* (published, waiting) → green **★ signing** → amber *still signs (overlap)* → hatched grey *verify-only* (valid forever). The black arrow is the **handover**: the instant signing moves from the old key to the new one. The dashed green line is the **next rotation**.

Three controls sit under the graph:

![Controls: A rotate now, B automatic rotation, C halt](docs/rotation-controls.png)

| | What it does | Signing | Old signatures | Good for |
|---|---|---|---|---|
| **A · Rotate now** (manual, immediate) | Promotes the next pending key right now (creating one if none is waiting). The old primary keeps signing for the **overlap** you set, then is verify-only. | never interrupted | all stay valid | scheduled change windows, tests |
| **B · Automatic rotation** | Rotates **every N** (3 seconds for a demo, up to years). Each tick it promotes the already-published pending key and publishes the next one. Presets: 3 s · 1 min · 1 hour · 1 day · 30 d · 90 d. | never interrupted | all stay valid | "set and forget" hygiene |
| **C · Halt** | The emergency brake. **No rotation happens at all** (automatic *or* manual) until you resume. A reason is required and audited. | **continues** with the current primary | unaffected | incident freeze, change freeze, "something looks wrong" |

![Halted: red banner, frozen future zone, Rotate-now disabled](docs/rotation-halted.png)

While halted: the banner is red, the timeline's future is hatched red ("frozen"), **Rotate now** is disabled with an explanation, and the automatic countdown is gone. **Resume** restarts the automatic interval from the moment you press it (it does *not* fire immediately). Retiring or revoking a key stays possible while halted, because a compromise must never wait on a freeze.

How the automatic scheduler behaves:

```mermaid
flowchart TD
    T(["tick every 0.5 s"]) --> M{"mode = auto<br/>and not halted?"}
    M -- no --> Z(["do nothing"])
    M -- yes --> D{"rotation due?<br/>(atomic claim in Postgres:<br/>exactly one winner, even with<br/>several service replicas)"}
    D -- yes --> Q{"a pending key<br/>is waiting?"}
    Q -- no --> C["create + publish one"]
    Q -- yes --> R
    C --> R["ROTATE: pending → primary<br/>old primary → retiring (overlap)<br/>trust_version +1 · audit KEY_ROTATED"]
    D -- no --> P
    R --> P{"a NEXT pending key<br/>is already published?"}
    P -- no --> N["publish the next pending key<br/>(verifiers can learn it early)"]
    P -- yes --> Z2(["done"])
    N --> Z2
```

Properties worth knowing:

* **The next key is always published before it is needed.** Even in automatic mode a pending key is waiting, so the "publish before use" rule holds.
* **The clock only moves forward on success.** The next due time is claimed *before* rotating, so a crash can't cause a rotation storm; the interval also restarts after any manual rotation.
* **Safety floor.** The minimum automatic interval is `AUTO_ROTATION_MIN_SECONDS` (default 1 for demos). A `Demo speed` warning appears for intervals under a minute: every rotation adds a key to the trust bundle and two events to the audit log. Use days or weeks for real deployments.
* **Everything is audited:** `ROTATION_POLICY_CHANGED`, `ROTATION_HALTED`, `ROTATION_RESUMED`, `KEY_CREATED`, `KEY_ROTATED` (actor `auto-rotation` for scheduled ones).
* **Publish lead time (optional safety rule).** Set `MIN_PUBLISH_LEAD_SECONDS` (e.g. 86400): a key must have been *Pending* at least that long before it can become primary, so every verifier has had time to fetch it. A fresh key is refused with the exact time left to wait. An operator can tick **Emergency override** (API: `force: true`); the override is recorded in the audit event (`lead_time_overridden`).

From the terminal or API:

```bash
./mldsa cli rotation status                     # mode, primary, pending, next rotation or HALTED
./mldsa cli rotation auto --every 3s --overlap 6s    # automatic, demo speed
./mldsa cli rotation auto --every 720h --overlap 24h # automatic, every 30 days
./mldsa cli rotation now --overlap 1h --reason "scheduled"   # manual, immediate
./mldsa cli rotation halt --reason "incident 42"             # emergency brake
./mldsa cli rotation resume
./mldsa cli rotation manual                     # turn automatic rotation off
```

| REST | RPC |
|---|---|
| `GET /v1/rotation` | `GetRotationStatus` (policy, halted?, next/last rotation, server time) |
| `POST /v1/rotation/policy` `{"policy":{"mode":"auto","intervalSeconds":"3","overlapSeconds":"6"}}` | `SetRotationPolicy` |
| `POST /v1/rotation/halt` `{"reason":"…"}` · `POST /v1/rotation/resume` | `HaltRotation` · `ResumeRotation` |
| `POST /v1/keys/rotate-now` `{"overlapSeconds":"-1"}` | `RotateNow` (−1 = use the policy overlap) |
| `GET /v1/keys?limit=60&light=true` | `ListKeys` (state counts included; `light` omits public keys for polling) |

### Runbook: scheduled rotation (zero downtime)

1. **Publish** the next key. *UI: Keys → Generate key.* CLI:
   `./mldsa cli key create --id proj-myteam-non-production-2026-02 --pending`
2. **Wait** until verifiers have fetched the new bundle (longer than their cache time; the bundle lists the key as `pending`). Check `trust_version` increased on the **Trust bundle** page.
3. **Rotate.** *UI: Keys → Make primary…* CLI:
   `./mldsa cli key rotate --to proj-myteam-non-production-2026-02 --overlap 24h --reason "scheduled"`
   Pick an overlap **longer than your longest CI job / queue delay**.
4. **Nothing to do for callers that omit `key_id`.** Callers that pinned the old key keep working until the overlap ends and see a warning in `SignResponse.warnings` (`signctl` prints it).
5. After the overlap the old key becomes **Retired** automatically. Leave it in the bundle.
6. Create the **next** pending key whenever you like.

### Runbook: emergency revocation (suspected compromise)

1. **Make sure a replacement is waiting.** If you have no pending key, create one now (`pending`), then **rotate with overlap 0** so signing resumes on the new key immediately.
2. **Revoke** the compromised key: *Keys → Revoke…* with a reason and, if you know it, **when the compromise started**. CLI-free API: `POST /v1/keys/state {"keyId":…,"state":"KEY_STATE_REVOKED","reason":…,"compromiseWindowStart":"2026-02-09T22:00:00Z"}`.
   * Signatures made **before** the window stay **trusted**.
   * No window given → **everything** that key signed is distrusted.
3. Verifiers pick up the new bundle (`trust_version` bumped, key now `revoked`). Re-sign anything made inside the window with the new key.
4. If you revoke the **primary** without a replacement, `Sign` with no `key_id` **fails loudly** ("there is no primary signing key") instead of silently signing with a distrusted key.

### The trust bundle (`signing-np.json`)

The service publishes one signed document describing every key. Fetch it from **Trust bundle** in the UI, `GET /v1/trust-bundle`, gRPC `AdminService.GetTrustBundle`, or `./mldsa cli trust fetch --out ./trust`. Real output from the walkthrough above (public keys shortened):

```json
{
  "schema": "signing-trust/v1",
  "trust_version": 4,
  "environment": "non-production",
  "updated_at": "2026-12-10T20:56:07Z",
  "expires_at": "2026-12-17T20:56:07Z",
  "primary_key_id": "proj-myteam-non-production-2026-02",
  "defaults": {
    "mode": "HASH_ML_DSA",
    "prehash": "SHA2_512",
    "context": "mldsa-signer/non-production/v1",
    "allowed_prehash": ["SHA2_384", "SHA2_512", "SHA3_384", "SHA3_512", "SHAKE256"]
  },
  "keys": [
    {
      "key_id": "proj-myteam-non-production-2026-01",
      "algorithm": "ML-DSA-65",
      "algorithm_oid": "2.16.840.1.101.3.4.3.18",
      "public_key_b64url": "grVAvTiuEO4e…Njug",
      "fingerprint_sha256": "a1d18655128452d4e730fe247f3b70aa06d7c40bccf6e9ee1fec09c8f1bff331",
      "state": "retiring",
      "signing_enabled": true,
      "signing_not_before": "2026-12-10T20:56:07.466032Z",
      "signing_not_after":  "2026-12-11T20:56:07.510998Z",
      "verify_not_after": null,
      "superseded_by": "proj-myteam-non-production-2026-02",
      "comment": "Overlap: still signing until signing_not_after, then verify-only."
    },
    {
      "key_id": "proj-myteam-non-production-2026-02",
      "algorithm": "ML-DSA-65",
      "algorithm_oid": "2.16.840.1.101.3.4.3.18",
      "public_key_b64url": "eFXwsI_0ADa5…Zdo",
      "fingerprint_sha256": "ab10ab0e2f39e4448fdb668dde3f7d5af0b0747c20605bc7f15d6b4019a55aea",
      "state": "active",
      "signing_enabled": true,
      "signing_not_before": "2026-12-10T20:56:07.510998Z",
      "signing_not_after": null,
      "verify_not_after": null,
      "supersedes": "proj-myteam-non-production-2026-01",
      "comment": "Primary. Callers that omit key_id sign with this key."
    }
  ]
}
```

A revoked key adds `revoked_at`, `compromise_window_start` and `revocation_reason`. A pending key looks like the active one with `"state":"pending"`, `"signing_enabled":false` and no window.

| Field | Purpose |
|---|---|
| `trust_version` | Increases on **every** key/state/primary change. Verifiers remember the highest seen and **reject lower** (stops an attacker replaying an old file from before a revocation). |
| `expires_at` | Verifiers **fail closed** after this and must re-fetch. The service stamps a fresh expiry on each fetch (`TRUST_TTL_HOURS`, default 168). |
| `primary_key_id` | The key used when `key_id` is omitted. |
| `defaults` | The mode, pre-hash, **context** and **allowed pre-hashes** verifiers should enforce. Allowed pre-hashes are derived from the primary key's λ, so a weak hash can't be smuggled in. |
| `signing_not_before / _after` | The window in which a key may have produced signatures. A signature dated outside it is rejected. |
| `state`, `signing_enabled` | Effective state at generation time (Retiring→Retired is computed). |

The document is signed with a **separate trust-root key** (detached `signing-np.json.sig`, FIPS 204 context `signing-trust/v1`). It is **never** signed by a key listed inside it, so rotating a signing key never breaks trust in the document itself.

> ⚠️ **Pin the trust root out-of-band.** The root public key and its fingerprint are shown on the Trust page and returned by the API, but a verifier must obtain/pin it **when provisioned**, not from the same place it downloads the file. In this demo the root key sits in Postgres like every other key; in production keep it offline or in an HSM and sign the bundle manually or with a threshold.

### Verifier rules (what `signctl verify --trust …` enforces)

```mermaid
flowchart TD
    A[fetch signing-np.json + .sig] --> B{"signature valid under the<br/>PINNED trust root?"}
    B -- no --> X1([reject])
    B -- yes --> C{"trust_version ≥ last accepted?<br/>not past expires_at?"}
    C -- no --> X2([reject: rollback / stale — fail closed])
    C -- yes --> D{"key_id in the document?"}
    D -- "no: refetch once" --> X3([reject])
    D -- yes --> E{"state pending?"}
    E -- yes --> X4([reject: never should have signed])
    E -- no --> F{"signed time inside<br/>signing_not_before … signing_not_after?"}
    F -- no --> X5([reject])
    F -- yes --> G{"key revoked?"}
    G -- "yes, signed on/after compromise_window_start<br/>(or no window)" --> X6([reject])
    G -- "no, or signed before the window" --> H{"pre-hash in allowed_prehash?<br/>context == defaults.context?"}
    H -- no --> X7([reject])
    H -- yes --> I["ML-DSA / HashML-DSA verify<br/>(offline, see §7)"] --> OK([TRUSTED])
```

```bash
./mldsa cli trust fetch --out ./trust                      # signing-np.json, .sig, trust-root.pub.pem
# pin ./trust/trust-root.pub.pem (compare its fingerprint out-of-band), then:
./mldsa cli trust verify --file trust/signing-np.json --root trust/trust-root.pub.pem --min-version 4
./mldsa cli verify --bundle app.bin.mldsa.json --file app.bin \
                   --trust trust/signing-np.json --root trust/trust-root.pub.pem --min-version 4
```
Real results from the walkthrough: an artifact signed by the **old** key after rotation prints `TRUSTED` with the note *"key is RETIRING; the primary is now …-02"*; replaying the older v3 document after accepting v5 prints `ROLLBACK: trust_version 3 is lower than the 5 you already accepted`; a doc with one edited field prints `trust document signature is INVALID for the pinned root key`.

### Continuity guarantees — what can go wrong, and why it doesn't

| Situation | Behaviour |
|---|---|
| Caller omits `key_id` | Always the current primary. Rotation is invisible to it. |
| Caller pinned the old key during overlap | Succeeds + `warnings` tells it to switch. After overlap: `FailedPrecondition` naming the current primary and saying to omit `key_id`. |
| Someone signs with a Pending key | Rejected, audited (`SIGN_REJECTED`), message says to promote it. |
| Rotation and signing race | Rotation is one DB transaction under a lock; a sign request sees either the old or the new primary, never none. |
| Verifier hasn't yet fetched the new bundle | It already has the key as `pending` (published ahead). If it still lacks it, it refetches once. |
| Old artifact verified a year later | Key stays in the bundle as `retired`; window check passes. |
| Key compromise | Revoke with a compromise window: earlier signatures stay trusted, later ones don't. Rotate with overlap 0 first so signing continues. |
| Attacker replays an old trust file | Rejected by `trust_version` / `expires_at`. |
| Primary revoked/retired with no replacement | `Sign` fails loudly; nothing signs with a bad key. Fix: promote a pending key. |
| Service restarts / DB restored | `primary_key_id` and `trust_version` live in Postgres. Restoring an *older* DB backup lowers `trust_version`: verifiers will reject it — bump it by making any key change. |

Every step is in the audit trail: `KEY_CREATED`, `KEY_ROTATED` (previous primary, overlap, trust version), `KEY_RETIRED`, `KEY_REVOKED` (compromise window), `TRUST_BUNDLE_FETCHED` (version + SHA-256 of the document).

### Moving keys to an HSM

Today `SeedBackend` keeps a 32-byte ML-DSA seed, AES-256-GCM-wrapped (AAD = key id + parameter set) in `keys.enc_seed`, with the wrapping key in `MASTER_KEY_HEX`. That protects against a leaked DB dump, **not** against someone who owns the backend host.

For production, implement the three-method [`KeyBackend`](backend/internal/service/backend.go) against an HSM/KMS that supports ML-DSA (e.g. via PKCS#11 or a vendor/cloud API), store a key *handle* in `enc_seed`, and the seed never exists in this process or in Postgres. Rotation, trust bundle, policy and audit are all above that seam. Check your HSM's support for HashML-DSA / pre-hash and for external `M′` input. The **trust root** should move to the HSM (or offline) too.

---

## 10. The state machine, made visual

**One idea explains everything: the trust bundle is the system's memory, and a verifier is a stateless interpreter.** No daemon "runs" the lifecycle inside a verifier and no database remembers which key was active last week. The bundle publishes the whole lifecycle as data; every verifier re-reads it for every signature and applies fixed rules to the fields. (The only thing a verifier may remember locally is the highest `trust_version` it has accepted, to refuse rollbacks.)

You can *see* all of this live: **Trust bundle** page → *The state machine — see it* and *Try it: how a verifier decides*.

![The state machine, drawn from the live bundle](docs/state-machine.png)

### 10.1 The five states

| State | May sign new? | Old signatures verify? | Why it exists |
|---|---|---|---|
| **Pending** | no | n/a (never signed) | Published early so every verifier already holds the key before it is used. |
| **Active** ★ | yes | yes | The primary. |
| **Retiring** | yes, until `signing_not_after` | yes | Overlap window so in-flight work finishes. |
| **Retired** | no | yes, **forever** | Old artifacts stay valid. Never deleted. |
| **Revoked** | no | only signatures made **before** `compromise_window_start` | Tombstone with a reason and a window. |

### 10.2 What moves a key between states

**Actions move keys; the clock only judges signature times.**

```mermaid
flowchart LR
    subgraph ACTIONS["ACTIONS — each publishes a new trust_version"]
      A1["create key"] --> P["Pending"]
      P -- "RotateKey / Rotate now / auto timer" --> AC["★ Active"]
      AC -- "a newer key is promoted" --> RG["Retiring"]
      AC -- "manual retire" --> RD["Retired"]
      P -- "retire (discard)" --> RD
      P -. "revoke" .-> RV["Revoked"]
      AC -. "revoke" .-> RV
      RG -. "revoke" .-> RV
      RD -. "revoke" .-> RV
    end
    RG -- "CLOCK: signing_not_after passes" --> RD
```

There is exactly **one** clock-driven transition: `Retiring → Retired` when the overlap ends. It does not need a version bump because the bundle already carries the window (`signing_not_after`); a verifier that applies the windows reaches the same decision whether or not it has seen the label flip. **Rely on the windows, not on the `state` label alone.**

### 10.3 Two clocks, two gates (the trap to never miss)

Every key has separate boundaries. They answer *different questions*:

```
 signing_not_before            signing_not_after                     verify_not_after
        │                             │                                     │
 ───────▼─────[ may CREATE signatures ]▼────────[ old signatures still ACCEPTED ]──▼───►
        │                             │                                     │
   cannot have signed         cannot create NEW                   stop accepting ANY
   before this                signatures after this               signature after this
                              (null = still open)                 (null = accepted forever)
```

Worked example, key 01 (replaced on 2026-02-01 with a one-day overlap):

```
              2026-01-01         2026-02-01 (cutover)    2026-02-02 (overlap ends)
                  │                     │                       │
 SIGNING   :      [═══ primary: signs ══][═ overlap: still signs ═]│ closed: signing_not_after
 VERIFYING :      [═══════ accepted forever (verify_not_after = null) ═════════════════════════▶
```

* `signing_not_after` is **not** a verification expiry. A signature made on 2026-01-15 still verifies in 2027.
* Only `verify_not_after` makes old signatures stop verifying (it is compared with **today's** date, the moment of verification). The service leaves it `null` (forever).
* The simulator draws both clocks on one picture and moves two markers: *signature made at* and *we are verifying at*.

### 10.4 The verifier's gates, in order

![Simulator: the red gate shows a signature made after the signing window closed](docs/simulator.png)

```mermaid
flowchart TD
    S(["signature: key_id, signed-at time, pre-hash, context"]) --> K{"1 key in the bundle?"}
    K -- no --> F1(["REJECT: unknown key"])
    K -- yes --> RV{"2 revoked?"}
    RV -- "yes" --> W{"signed before<br/>compromise_window_start?"}
    W -- "no / no window" --> F2(["REJECT: compromised"])
    W -- yes --> PN
    RV -- no --> PN{"3 pending?"}
    PN -- yes --> F3(["REJECT: must not have signed yet"])
    PN -- no --> SB{"4 signed ≥ signing_not_before?"}
    SB -- no --> F4(["REJECT: too early"])
    SB -- yes --> SA{"5 signed ≤ signing_not_after?"}
    SA -- no --> F5(["REJECT: key could not sign then"])
    SA -- yes --> VA{"6 verifying today ≤ verify_not_after?"}
    VA -- no --> F6(["REJECT: verification window closed"])
    VA -- yes --> PH{"7 pre-hash allowed?<br/>context matches?"}
    PH -- no --> F7(["REJECT: policy"])
    PH -- yes --> CR{"8 ML-DSA / HashML-DSA<br/>math verifies?"}
    CR -- no --> F8(["REJECT: bad signature"])
    CR -- yes --> OK(["TRUSTED"])
```

Implemented in Go (`backend/internal/trust`, used by `signctl verify --trust`) and mirrored in the browser simulator; a parity test (`node frontend/src/verifier.test.mjs`) runs the same cases against both.

### 10.5 Memory across bundle versions (continuity)

Each `trust_version` is a snapshot of every key. Moving from one snapshot to the next must obey **"state is additive, not destructive"**:

```
v3  [01 pending]
v4  [01 active ★]  [02 pending]
v5  [01 retiring]  [02 active ★]  [03 pending]      ← rotation
v6  [01 retired]   [02 active ★]  [03 pending]      ← overlap over (clock)
v7  [01 retired]   [02 revoked]   [03 active ★]     ← 02 compromised: revoked, 03 promoted
                   (entry kept, with window)
```

`signctl trust verify --previous` rejects a new bundle that breaks continuity:

```bash
./mldsa cli trust verify --file new/signing-np.json --root trust-root.pub.pem \
                         --min-version 5 --previous old/signing-np.json
```

| The new bundle … | Result |
|---|---|
| has a lower `trust_version` | **rejected** (rollback) |
| is past `expires_at` | **rejected** (stale, fail closed) |
| **deletes** any key | **rejected** ("unknown key" would replace "revoked") |
| un-revokes a key, or moves `compromise_window_start` **later** | **rejected** |
| reopens or **extends** a closed signing window | **rejected** |
| rewrites `signing_not_before`, or swaps a key's public key | **rejected** |
| sets/shortens `verify_not_after` | allowed, **warned** (old artifacts will stop verifying) |
| adds a pending key, retires a key, shortens a window | accepted |

### 10.6 The three rules

1. **A new `trust_version` changes the plan; time only judges.** (Rotate, retire, revoke are actions that publish a version; the single clock transition, overlap end, is already encoded in a window.)
2. **Signing and verifying are separate gates.** `signing_not_after` stops new signatures; only `verify_not_after` stops old ones verifying.
3. **State is additive.** Retiring keys keep verifying, pending keys are published ahead, revoked keys stay as tombstones. Deleting an entry breaks continuity.

> **One-sentence rule:** rotate signing forward; keep verification backward; pre-publish the future; never delete revoked entries; refresh before `expires_at`.

### 10.7 If you have seen a different write-up of this model

The bundle format is the same shape, but a few details differ here **on purpose**. This table is the source of truth for this service:

| Topic | Common write-up | This service |
|---|---|---|
| Old key after cutover | `retiring`, `signing_enabled:false`, verify-only immediately | `retiring` **may still sign until `signing_not_after`** (the overlap, so in-flight jobs finish; `signing_enabled:true` then). Overlap `0` gives the "stop immediately" behaviour. |
| "Time never changes state" | strictly true | true for every action; **one exception**: `retiring → retired` flips by clock (the window already says it, so verifiers lose nothing). |
| `verify_not_after` compared with | sometimes the *signature* time | **verification time (today)**: "after this date old signatures stop verifying", independent of when they were signed. The service leaves it `null`. |
| Pending key's `signing_not_before` | a planned future date | `null` until promotion. Activation is an **action**, not a date you promise in advance. The optional publish **lead time** enforces "verifiers have seen it first". |
| Revoked: before / during / after | three zones (`maybe OK`, `suspect`, `unauthorized`) | two: signed **before** `compromise_window_start` → still trusted; **on/after** (or no window recorded) → rejected. |
| Anti-rollback & no deleted keys | described | **enforced**: `--min-version`, `--previous` continuity check, `expires_at`. |

---

## 11. Configuration

Edit `.env` (created by `./up`; `MASTER_KEY_HEX` is generated for you), then `./up` again.

| Variable | Default | Meaning |
|---|---|---|
| `UI_PORT` `API_PORT` `GRPC_PORT` `PG_PORT` | 8480 8481 8482 8483 | host ports |
| `DEMO_MODE` | `true` | enables *Load demo data* |
| `MAX_MESSAGE_BYTES` | 16777216 | cap for content sent to the server (Pure mode, server-side hashing) |
| `ENFORCE_HASH_STRENGTH` | `true` | pre-hash collision strength must be ≥ λ |
| `DETERMINISTIC_SIGNING` | `false` | `false` = hedged signing (FIPS 204 default) |
| `ENVIRONMENT` | `non-production` | written into the trust bundle; also the default signing context `mldsa-signer/<env>/v1` |
| `TRUST_FILE_NAME` | `signing-np.json` | file name of the trust bundle |
| `TRUST_TTL_HOURS` | 168 | how long a fetched trust bundle is valid before verifiers fail closed |
| `OBSERVABILITY` | `true` | start the monitoring stack with `./up` (`./up core` skips it once) |
| `METRICS_PORT` `PROM_PORT` `THANOS_PORT` `ALERTMANAGER_PORT` `GRAFANA_PORT` `MINIO_PORT` | 8484 8490 8491 8492 8493 8494 | host ports of the monitoring modules |
| `PROBE_INTERVAL` | `15s` | how often the canary signs and verifies end to end |
| `AUDIT_VERIFY_INTERVAL_SECONDS` | 60 | background re-verification of the audit hash chain (0 = off; cost is linear in the log) |
| `METRICS_ADDR` | `:9100` | where signerd serves `/metrics` (kept off the public API port) |
| `AUTO_ROTATION_MIN_SECONDS` | 1 | smallest automatic-rotation interval the API accepts (demo friendly; use hours/days in production) |
| `MIN_PUBLISH_LEAD_SECONDS` | 0 | a key must be Pending this long before it can become primary (0 = no wait; production: more than your verifiers' bundle cache time, e.g. 86400). Emergency override is audited. |
| `TRUST_CONTEXT` | `mldsa-signer/<env>/v1` | the context verifiers should require (advisory; set it on every Sign call) |
| `MASTER_KEY_HEX` | generated | 32-byte key wrapping stored seeds. **Lose it and existing keys are unusable.** |

---

## 12. Project layout & tests

```
mldsa                     one-word runner (up / down / clean / cli / …)
docker-compose.yml        postgres · backend · frontend · signctl (tools profile)
proto/signer/v1/          the API contract
backend/
  cmd/signerd             server (gRPC + REST)         cmd/signctl   CLI
  internal/mldsa          ML-DSA params, hash registry, HashML-DSA M′ builder (+ tests)
  internal/service        Sign, GetVerificationMaterial, policy, KeyBackend seam, demo seed
  internal/store          Postgres, migrations, audit hash chain, rotation + trust version
  internal/metrics        every Prometheus metric + the DB-backed collector (+ tests)
  cmd/sigprobe            end-to-end canary and alert-webhook logger
  internal/trust          signing-<env>.json format, verifier rules, cross-version continuity check (+ tests)
frontend/src/verifier.js  the same rules as ordered gates for the simulator (+ verifier.test.mjs parity test)
observability/            prometheus (scrape + 60 rules), alertmanager, thanos objstore, grafana (provisioning + generated dashboards), tools/gen_docs.py
docs/                     screenshots, METRICS.md and ALERTS.md (generated)
  internal/httpapi        REST ↔ same service
  gen/signer/v1           generated protobuf/gRPC code
  third_party/circl       trimmed cloudflare/circl v1.6.1 + 2-function patch (see PATCH.md)
frontend/                 React (Vite) UI, streaming hashing in src/hashing.js
```

```bash
cd backend && go test ./internal/mldsa ./internal/keywrap                       # crypto unit tests
TEST_DATABASE_URL='postgres://signer:signer@localhost:8483/signer?sslmode=disable' go test ./internal/service   # needs the running stack's Postgres (use a scratch DB)
```

Regenerate stubs after editing the proto: `protoc -I proto --go_out=backend/gen --go_opt=paths=source_relative --go-grpc_out=backend/gen --go-grpc_opt=paths=source_relative proto/signer/v1/signer.proto`.

### About the Cloudflare circl patch
Upstream circl exposes **pure** ML-DSA only. HashML-DSA signs a different `M′` (prefix `0x01`, OID, digest), so `third_party/circl` adds one file per parameter set exporting `SignInternalTo` / `VerifyInternal` — circl's own `Sign_internal`/`Verify_internal` (already tested upstream against NIST ACVP), just exported. All `M′` construction lives in [`hashmldsa.go`](backend/internal/mldsa/hashmldsa.go), which is small enough to review in minutes. Details: [`PATCH.md`](backend/third_party/circl/PATCH.md). If circl adds a native HashML-DSA API, delete the `replace` in `go.mod`.

---

## 13. Production checklist

- [ ] **Private keys in an HSM/KMS** (implement `KeyBackend`). Remove `MASTER_KEY_HEX`. Move the **trust root** offline/HSM too.
- [ ] **Rotation schedule** (e.g. automatic every 90 days) with `MIN_PUBLISH_LEAD_SECONDS` > your verifiers' bundle cache time; overlap longer than your longest job. Rehearse **Halt** and the emergency override.
- [ ] **Monitoring hardening** — see §15.10 (auth/TLS on every monitoring UI, real alert receivers, dead-man's switch, audit-head anchoring).
- [ ] **Distribute the trust root fingerprint** to verifiers at provisioning; make them enforce `trust_version`, `expires_at` and the context.
- [ ] **Authentication & authorisation** in front of the API (mTLS or OIDC); derive the actor from the verified identity, never from `X-Actor`. Add per-key / per-target-type permissions and approval workflows if signing should need two people.
- [ ] **TLS** everywhere; don't publish Postgres.
- [ ] **Separate DB roles**: the service role may `INSERT` into `audit_events`/`signatures` but not `ALTER`/`DISABLE TRIGGER`.
- [ ] **Anchor the audit head hash** externally on a schedule; ship events to a SIEM/WORM store.
- [ ] **Rate limits, request quotas**, and alerting on `SIGN_REJECTED` spikes.
- [ ] **Backups** of Postgres (and of the wrapping key's custody, if still used).
- [ ] **Independent verification**: cross-check signatures with a second FIPS 204 implementation before relying on HashML-DSA interoperability.

**Scope notes.** This service produces *detached ML-DSA signatures over bytes*. It is not a certificate authority: signing a certificate here is an attestation of its DER bytes, not X.509 issuance.

---

## 14. Troubleshooting

| Symptom | Fix |
|---|---|
| `Port 8480 is already in use` | change `UI_PORT` (etc.) in `.env`, `./up` |
| `Docker is installed but not running` | start Docker Desktop / `systemctl start docker` |
| UI says *Cannot reach the API* | `./mldsa status`, then `./mldsa logs backend` |
| `cannot unwrap the stored private key` (MASTER_KEY_HEX mismatch) | `.env` was replaced after keys were created. Restore the old `MASTER_KEY_HEX`, or `./clean` and start over |
| `hash collision strength is below…` | choose SHA-384/512 (or SHA3-384/512, SHAKE256) for ML-DSA-65/87 |
| "Pure mode is capped at 16 MiB" | use HashML-DSA (hash locally, send digest) |
| Hashing a huge file is slow with SHAKE / SHA-512/256 | those are pure-JS in browsers; use SHA-512, or `./mldsa cli sign` |
| Everything stuck on first `up` | first build downloads base images; `./mldsa logs` shows progress |
| `key rotation is HALTED` | someone pressed Halt (Rotation → box C). Resume it, or fix the incident first; signing still works |
| `was published only … ago` | the publish lead time is on: wait, or use the audited emergency override |
| `there is no primary signing key right now` | the primary was retired/revoked: promote a pending key (Keys → Make primary…) |
| `key … is PENDING` | it is published but not in use: rotate it in, or omit `key_id` |
| `key … is RETIRED … current primary is …` | caller pinned an old key: omit `key_id` to follow the primary |
| Start completely fresh | `./clean` then `./up` |

---

## 15. Observability (Prometheus + Thanos + Grafana)

> **Assumption to confirm:** "Titan" was read as **Thanos** (Prometheus's long-term storage/query layer). Prometheus and Thanos are both deployed *and* both monitored (§15.4, row "Meta-monitoring").

### 15.1 Overall architecture — what is monitored and by whom

```mermaid
flowchart LR
  subgraph USERS["People and systems"]
    U["Browser<br/>React UI"]
    C["CI / services<br/>gRPC · REST · signctl"]
    V["Verifiers<br/>offline: signature bundle<br/>+ signed trust bundle"]
  end

  subgraph SYS["SIGNING SYSTEM  (everything in this box is monitored)"]
    NG["nginx :8480<br/>UI + /api proxy"]
    SD["signerd<br/>REST :8481 · gRPC :8482<br/>sign · verify · rotation · trust bundle<br/>/metrics :9100"]
    PG[("Postgres :8483<br/>wrapped key seeds<br/>signatures<br/>audit hash chain")]
    PR["sigprobe — end-to-end canary<br/>sign → verify → OFFLINE verify<br/>→ trust-bundle checks"]
  end

  subgraph EXP["Exporters (translate to Prometheus metrics)"]
    PGE["postgres-exporter :9187"]
    NGE["nginx-exporter :9113"]
  end

  subgraph MON["MONITORING  (compose profile: observability)"]
    P["Prometheus :8490<br/>scrape every 5 s · 60 rules<br/>6 h local TSDB"]
    AM["Alertmanager :8492<br/>routing · grouping · inhibition"]
    SC["Thanos sidecar<br/>uploads 2 h blocks"]
    M[("MinIO :8494<br/>S3 bucket 'thanos'")]
    ST["Thanos store gateway<br/>serves old data"]
    CP["Thanos compactor<br/>merge · downsample · retention"]
    Q["Thanos Query :8491<br/>fresh + historical"]
    G["Grafana :8493<br/>3 dashboards"]
  end

  RX["Alert receiver<br/>demo: sigprobe log<br/>prod: Slack / PagerDuty / e-mail"]

  U --> NG --> SD
  C --> SD
  SD --> PG
  V -. "fetch trust bundle" .-> SD
  PR -- "real gRPC calls" --> SD

  PGE --> PG
  NGE --> NG

  P -. "scrape :9100" .-> SD
  P -. scrape .-> PR
  P -. scrape .-> PGE
  P -. scrape .-> NGE
  P -. "scrape (meta-monitoring)" .-> SC
  P -. scrape .-> ST
  P -. scrape .-> CP
  P -. scrape .-> Q
  P -. scrape .-> M
  P -. scrape .-> AM
  P -. scrape .-> G

  P -- "alerts" --> AM -- "webhook" --> RX
  P -- "finished 2 h blocks" --> SC -- "upload" --> M
  M --> ST
  M --> CP
  SC --> Q
  ST --> Q
  Q --> G
```

How to read it: **solid arrows** are requests/data flow; **dotted arrows** are Prometheus *scrapes* (the monitoring links). The canary `sigprobe` is both *monitored* (Prometheus scrapes it) and *a monitor* (it exercises the real signing and trust path and reports whether it worked).

**Who watches the watchers (meta-monitoring):**

| Component | Watched by | Signals | Alert |
|---|---|---|---|
| signerd | Prometheus (`:9100`) **and** the canary | the `signer_*` metrics (§15.5, full list in docs/METRICS.md) | `SignerDown`, plus all §15.5 alerts |
| Postgres | `postgres-exporter` + signerd's own DB probe | `pg_up`, deadlocks, `signer_db_up`, pool waits | `PostgresDown`, `SignerDatabaseDown`, `PostgresDeadlocks` |
| nginx | `nginx-exporter` | `nginx_up`, connections, requests | `NginxDown` |
| **Prometheus** | itself, and the sidecar | rule-evaluation failures, notifications dropped, compactions, scrape slowness | `PrometheusRuleEvaluationFailing`, `PrometheusNotConnectedToAlertmanager`, `PrometheusNotificationsDropped`, `PrometheusTSDBCompactionsFailing`, `PrometheusScrapeSlow` |
| **Thanos sidecar** | Prometheus | `thanos_sidecar_prometheus_up`, uploads, upload failures | `ThanosSidecarPrometheusUnreachable`, `ThanosSidecarUploadFailing`, `ThanosSidecarNoRecentUpload`, `ThanosSidecarShipperFailures` |
| **Thanos store** | Prometheus | object-store operation failures, blocks loaded | `ThanosStoreObjectStoreFailing` |
| **Thanos compactor** | Prometheus | `thanos_compact_halted`, iterations | `ThanosCompactHalted`, `ThanosCompactNotRunning` |
| **Thanos Query** | Prometheus | store endpoints connected (expects 2) | `ThanosQueryNoStores` |
| MinIO | Prometheus (`/minio/v2/metrics/cluster`) | up, free capacity | `MinioDown`, `MinioLowFreeSpace` |
| Alertmanager | Prometheus | notifications failed, reachability | `AlertmanagerNotificationsFailing`, `TargetDown` |
| Grafana | Prometheus | up | `TargetDown` |
| **The alert pipeline end to end** | an always-firing `Watchdog` alert | if it stops arriving at the receiver, alerting is broken | (route it to a dead-man's-switch service in production) |

### 15.2 Run it

```
./up          # signer + the whole monitoring stack
./up core     # signer only (no monitoring)
./down        # stop (data kept)       ./clean   # delete everything
./mldsa status    # health of every component      ./mldsa alerts   # firing alerts
./mldsa metrics   # signer metrics in the terminal ./mldsa logs sigprobe   # canary + received alert webhooks
```

Open **Grafana → http://localhost:8493** (home dashboard: *Signer — Security & Compliance*). The UI has a **Monitoring** page with links and a summary.

### 15.3 The Docker modules

| Service | Image | Role | Host port | State |
|---|---|---|---|---|
| `backend` (signerd) | built here | the service; **exports `/metrics`** on `:9100` | 8484 → metrics | — |
| `sigprobe` | built here | synthetic end-to-end canary + alert webhook logger | — | — |
| `postgres-exporter` | `prometheuscommunity/postgres-exporter:v0.15.0` | Postgres health metrics | — | — |
| `nginx-exporter` | `nginx/nginx-prometheus-exporter:1.2.0` | nginx health metrics (`/stub_status`, internal networks only) | — | — |
| `prometheus` | `prom/prometheus:v2.53.1` | scrape, rules, alerts; 6 h local retention; 2 h blocks | 8490 | `promdata` |
| `thanos-sidecar` | `quay.io/thanos/thanos:v0.35.1` | uploads Prometheus blocks to MinIO; serves fresh data to Query | — | shares `promdata` |
| `minio` + `minio-init` | `minio/minio`, `minio/mc` | S3-compatible object store; creates bucket `thanos` | 8494 (console) | `miniodata` |
| `thanos-store` | thanos v0.35.1 | serves historical blocks from MinIO | — | `thanosstore` |
| `thanos-compact` | thanos v0.35.1 | compaction, downsampling, retention (30 d raw / 90 d 5 m / 365 d 1 h). **Run exactly one.** | — | `thanoscompact` |
| `thanos-query` | thanos v0.35.1 | one query API over sidecar + store; dedups on label `replica` | 8491 | — |
| `alertmanager` | `prom/alertmanager:v0.27.0` | routing, grouping, inhibition; demo webhook receiver | 8492 | `amdata` |
| `grafana` | `grafana/grafana:11.1.0` | dashboards provisioned from `observability/grafana/dashboards` | 8493 | `grafanadata` |

Why Thanos at all? Prometheus alone keeps a few hours here (`--storage.tsdb.retention.time=6h`). Thanos turns each finished 2-hour block into durable object storage, so compliance questions like *"how many keys were revoked in Q3?"* or *"when did this primary key start signing?"* remain answerable months later with the same PromQL, through one endpoint (Thanos Query), without a single large Prometheus.

### 15.4 What is monitored — at a glance

| Layer | Examples of what is measured | Where |
|---|---|---|
| **Audit evidence** | hash-chain valid / freshness / coverage, log advancing with signatures, events by action | `signer_audit_*` |
| **Key custody & lifecycle** | keys by state, primary exists/age, rotation mode/halt/overdue, revocations, unwrap failures, key backend posture | `signer_keys`, `signer_primary_*`, `signer_rotation_*`, `signer_key_unwrap_*`, `signer_build_info` |
| **Crypto policy** | rejections by reason, mode × pre-hash × target mix, self-verification failures, verify outcomes | `signer_sign_*`, `signer_verify_*` |
| **Trust distribution** | trust version, bundle size/TTL/fetches, continuity, pinned-root changes, signing key allowed by bundle | `signer_trust_*`, `probe_trust_*` |
| **End-to-end assurance** | canary sign / verify / offline-verify / trust steps | `probe_*` |
| **Availability & performance** | success ratio (SLO 99.9%), error-budget burn, latency p50/p95/p99, HTTP/gRPC codes, DB pool, Go runtime | `signer_sign_*`, `signer_http_*`, `signer_grpc_*`, `signer_db_*`, `go_*` |
| **Meta-monitoring** | Prometheus, Thanos ×4, MinIO, Alertmanager, Grafana, Watchdog | `prometheus_*`, `thanos_*`, `minio_*`, `alertmanager_*`, `up` |

Full machine-generated references: **[docs/METRICS.md](docs/METRICS.md)** (every metric, type, labels, meaning) and **[docs/ALERTS.md](docs/ALERTS.md)** (every alert with its condition, severity and action).

### 15.5 Security & compliance: what exactly is monitored

> **How to read these tables.** *Parameter* = the thing measured. *Metric* = the exact Prometheus series. *Why it matters* = the security or compliance reason. *Alert* = what fires and at what threshold. The **"Typical control"** headings name the kind of assurance each group helps you evidence (NIST SP 800-53 / ISO/IEC 27001:2022 / SOC 2). **This is informational: it shows what is measured, not that any framework is satisfied. Compliance depends on your own control design, thresholds and evidence process.**

#### A. Audit integrity and completeness — *is the evidence trustworthy?*
*Typical control: audit-record generation and protection (NIST AU-2, AU-9, AU-10, AU-12), logging (ISO 27001 A.8.15), monitoring for anomalies (SOC 2 CC7.2).*

| Parameter | Metric | What it measures | Why it matters | Alert |
|---|---|---|---|---|
| Audit hash chain valid | `signer_audit_chain_valid` | 1 = the whole chain re-verifies from genesis; 0 = an event was edited, deleted or reordered | Tamper evidence: the audit trail is only evidence if it can prove it was not altered | `SignerAuditChainBroken` — **critical**, immediately |
| Time since last verification | `signer_audit_chain_last_verified_timestamp_seconds` | when the background verifier last finished | An un-run verifier means integrity is *unproven* | `SignerAuditVerifierStale` — warning, > 5 min |
| Coverage and cost | `signer_audit_chain_events_checked`, `signer_audit_chain_verify_duration_seconds` | events covered; how long a full check takes | Shows the *whole* log was checked; capacity planning (cost grows with the log) | dashboard |
| Log advances with activity | `signer_audit_head_seq`, `signer_signatures_total` | newest audit sequence vs signatures stored | Completeness: every signature must have an audit event (same DB transaction) | `SignerSigningWithoutAudit` — **critical** |
| Events by action | `signer_audit_events_total{action}` | totals for KEY_CREATED, KEY_ROTATED, KEY_RETIRED, KEY_REVOKED, SIGN_SUCCEEDED, SIGN_REJECTED, VERIFY_CALLED, VERIFICATION_MATERIAL_FETCHED, TRUST_BUNDLE_FETCHED, ROTATION_POLICY_CHANGED, ROTATION_HALTED, ROTATION_RESUMED, AUDIT_CHAIN_VERIFIED, TRUST_ROOT_CREATED | Baselines and anomaly detection; true totals from the database (survive restarts) | dashboard; `SignerKeyRevoked` |

**Attributes recorded inside every audit event** (these live in the tamper-evident log, *not* in metrics, because they are per-event and high-cardinality): event id and sequence, timestamp (µs), **actor**, **client address**, **action**, subject type and id, previous-hash and hash, and a details document. Details by action:

| Action | Attributes captured |
|---|---|
| `SIGN_SUCCEEDED` | key id, parameter set, mode, pre-hash, digest (hex) and algorithm, source size, **target type/name/uri/service**, context, **reason**, request id, signature id, signature SHA-256, how the key was selected (primary or explicit), warnings |
| `SIGN_REJECTED` | same context **plus** the rejection code and message (weak hash, revoked key, too large …) |
| `KEY_CREATED` / `KEY_RETIRED` / `KEY_REVOKED` | key id, algorithm, label, fingerprint, key backend, resulting state/primary, trust version, **revocation reason and compromise window** |
| `KEY_ROTATED` | new primary, previous primary, overlap seconds, old key's signing deadline, reason, trust version, whether the publish lead time was overridden |
| `ROTATION_POLICY_CHANGED` / `_HALTED` / `_RESUMED` | mode, interval, overlap, algorithm, **who halted and why** |
| `VERIFY_CALLED`, `VERIFICATION_MATERIAL_FETCHED`, `TRUST_BUNDLE_FETCHED` | who looked, subject, result, key state, trust version, SHA-256 of the bundle served |
| `AUDIT_CHAIN_VERIFIED` | validity, events checked, head hash (anchor it externally) |

#### B. Key management and custody — *are keys created, used, rotated and retired within policy?*
*Typical control: cryptographic key establishment and management (NIST SC-12, SP 800-57 cryptoperiods), use of cryptography (ISO 27001 A.8.24), change control (NIST CM-3, ISO A.8.32, SOC 2 CC8.1).*

| Parameter | Metric | What it measures | Why it matters | Alert |
|---|---|---|---|---|
| Key inventory by state | `signer_keys{state}` | PENDING / ACTIVE / RETIRING / RETIRED / REVOKED counts | An always-current key inventory and lifecycle position | dashboard |
| Which key signs now | `signer_primary_key_info{key_id,algorithm}` | the primary key and its algorithm (ML-DSA-44/65/87) | Change tracking; confirms an approved algorithm is in use | dashboard |
| Primary exists | `signer_no_primary_key` | 1 if there is no primary | Unsafe/outage state: callers without `key_id` cannot sign | `SignerNoPrimaryKey` — **critical**, > 1 min |
| Primary key age | `signer_primary_key_age_seconds` | time since the primary started signing | **Cryptoperiod** compliance | `SignerPrimaryKeyPastCryptoperiod` — warning, > 90 days (**set to your policy**) |
| Rotation policy | `signer_rotation_mode{mode}`, `signer_rotation_interval_seconds`, `signer_rotation_overlap_seconds` | manual vs automatic; interval; overlap | Policy drift and change evidence | dashboard |
| Rotation frozen | `signer_rotation_halted` | 1 while the emergency brake is on | Change-control visibility; forgotten freezes age the key | `SignerRotationHalted` warning > 30 min; `…HaltedTooLong` **critical** > 24 h |
| Schedule adherence | `signer_next_rotation_timestamp_seconds`, `signer_last_rotation_timestamp_seconds` | when the next/last rotation is/was | Detects a stuck scheduler | `SignerAutoRotationOverdue` — warning, > 60 s late |
| Next key pre-published | `signer_keys{state="PENDING"}` | a pending key exists in auto mode | Verifiers must know the next key before it signs | `SignerNoPendingKeyPublished` — warning, > 5 min |
| Rotation outcomes | `signer_rotations_total{trigger,outcome}` | auto/manual × success / halted / lead_time / failed | Who rotates; refused or premature promotions | `SignerRotationRefused` — warning |
| Revocations | `signer_keys{state="REVOKED"}`, `signer_audit_events_total{action="KEY_REVOKED"}` | revoked keys; new revocations | Compromise response tracking | `SignerKeyRevoked` — warning |
| Private-key unwrap failures | `signer_key_unwrap_failures_total` | stored key could not be decrypted | Wrong/rotated master key, restored DB mismatch, **tampered key row** | `SignerKeyUnwrapFailure` — **critical** |
| Key-protection posture | `signer_build_info{key_backend,environment,version}` | where private keys live; environment | A demo backend (keys in Postgres) must never run in production | `SignerDemoKeyStorageInProduction` — warning |
| Usage of the primary | `signer_signatures_by_key_total{key_id}` | signatures made with the primary (bounded cardinality) | Usage-limit tracking per key | dashboard |

#### C. Cryptographic policy enforcement — *is only approved cryptography used, and does it work?*
*Typical control: cryptographic protection and algorithm policy (NIST SC-13, ISO A.8.24), integrity monitoring (NIST SI-4, SI-7).*

| Parameter | Metric | What it measures | Why it matters | Alert |
|---|---|---|---|---|
| Rejections by reason | `signer_sign_rejections_total{reason}` | `weak_hash`, `key_pending`, `key_retired`, `key_revoked`, `no_primary`, `too_large`, `cannot_unwrap`, `key_not_found`, `invalid` | Proves policy is *enforced*; reveals misuse or misconfiguration | `SignerRejectionSpike` warning > 20/5 min; `SignerWeakHashAttempts` info > 5/15 min; `SignerStaleKeyUsage` info |
| Mode / pre-hash / target mix | `signer_sign_requests_total{mode,hash,target_type,outcome}` | Pure vs HashML-DSA; which hash; what kind of object; success/rejected/error | Only approved algorithms and expected object types are being signed; drift detection | dashboard |
| Self-verification failures | `signer_sign_self_verify_failures_total` | a freshly made signature failed the service's own verification | Hardware/memory fault or library defect: **stop trusting new signatures** | `SignerSelfVerificationFailure` — **critical** |
| Verification outcomes | `signer_verify_requests_total{result}` | `trusted` / `untrusted` (valid but key revoked/pending) / `invalid` (tampered) | `invalid` = tamper attempts; `untrusted` = use of revoked material | dashboard |
| Data volume | `signer_sign_source_bytes_total{mode}`, `signer_sign_message_bytes` | bytes covered; bytes uploaded | Capacity, baseline for anomalies (multi-GB digests show here) | dashboard |
| Callers on retiring keys | `signer_sign_warnings_total{kind="key_retiring"}` | calls answered with a "switch key" warning | Callers pinned a key id instead of following the primary | dashboard |

Per-signature attributes (algorithm/parameter set, context, hash OID, digest, target) are in the **audit log** (§15.5-A), not in metrics.

#### D. Trust distribution and verifier safety — *can verifiers trust what we publish?*
*Typical control: protection of trust anchors and key distribution (NIST SC-12, SC-17, SC-23), configuration integrity (NIST CM-6).*

| Parameter | Metric | What it measures | Why it matters | Alert |
|---|---|---|---|---|
| Trust version | `signer_trust_version` | monotonic version; changes only on key actions | Verifiers refuse lower versions (rollback protection); change tracking | dashboard |
| Keys listed | `signer_trust_bundle_keys` | keys in the bundle | A key must never disappear (see continuity) | via continuity alert |
| Bundle distribution | `signer_trust_bundle_fetches_total`, `…_last_fetch_timestamp_seconds`, `…_size_bytes`, `…_generate_duration_seconds`, `signer_trust_bundle_ttl_seconds` | how often, how big, how fast, validity window | Stale/slow trust distribution makes verifiers fail closed | `SignerTrustBundleShortValidity` (via canary) |
| **Continuity** | `probe_trust_continuity_ok` | newest bundle is a legal successor of the previous (nothing deleted, nothing un-revoked, no signing window reopened) | A deleted or un-revoked key silently re-trusts bad signatures | `SignerTrustContinuityBroken` — **critical** |
| **Trust root pinned** | `probe_trust_root_changed_total` | the root key differed from the pinned one | Impersonated service or unplanned root change | `SignerTrustRootChanged` — **critical** |
| Signing key allowed by bundle | `probe_signing_key_allowed_by_bundle` | the key that just signed is allowed (window, state, revocation) by the published bundle | Signatures made now would be rejected by verifiers | `SignerSigningKeyNotAllowedByBundle` — **critical** |
| Validity margin / version seen | `probe_trust_bundle_expires_in_seconds`, `probe_trust_version`, `probe_primary_matches_signing_key` | how long a fetched bundle is valid; version the probe saw; consistency | Detects TTL misconfiguration and half-finished rotations | `SignerTrustBundleShortValidity` — warning, < 1 h |

#### E. End-to-end assurance — *does it actually work, right now, the way a real client and verifier use it?*
*Typical control: continuous monitoring and security-function verification (NIST CA-7, SI-6), SOC 2 CC7.2.*

| Parameter | Metric | What it measures | Why it matters | Alert |
|---|---|---|---|---|
| Canary steps | `probe_step_success{step}` (`sign`, `verify`, `material`, `trust`) | `sign` real Sign with the primary (no key_id); `verify` the service says valid **and trusted**; `material` the signature verifies **offline** with the exported public key (independent of the service's own Verify); `trust` the bundle's signature (pinned root), expiry, rollback, continuity, key allowed | Catches failures no internal metric can: a service that is "up" but producing untrusted signatures | `SignerProbeStepFailing` — **critical**, > 1 min |
| Freshness | `probe_last_success_timestamp_seconds`, `probe_runs_total{outcome}` | last fully successful run | The probe itself stopping must also alert | `SignerProbeStale` — **critical**, > 2 min |
| Step timings | `probe_step_duration_seconds{step}`, `probe_step_duration_histogram_seconds` | latency of each step | Early performance regression signal | dashboard |

> The canary signs a tiny message every `PROBE_INTERVAL` (default 15 s) as actor `sigprobe`, target name `synthetic-canary`, so its events are easy to filter in the audit trail.

#### F. Availability and performance — *is the service up and fast enough?*
*Typical control: availability and capacity monitoring (SOC 2 A1.1/A1.2, ISO A.8.6, A.8.16, NIST SI-4).*

| Parameter | Metric | What it measures | Alert |
|---|---|---|---|
| Service up | `up{job="signer"}` | Prometheus can scrape the signer | `SignerDown` — critical, 30 s |
| Sign success ratio / error budget | `signer:sign_error_ratio:rate5m/1h`, `signer:sign_error_budget_burn:5m/1h` (from `signer_sign_requests_total{outcome="error"}`) | server-side failures only (client rejections excluded); SLO 99.9% | `SignerErrorBudgetFastBurn` critical (burn > 14.4×); `SignerHighErrorRate` warning > 1% |
| Latency | `signer_sign_duration_seconds` (p50/p95/p99) | Sign latency inside the service | `SignerHighLatency` — warning, p99 > 500 ms |
| API traffic | `signer_http_requests_total`, `signer_http_request_duration_seconds`, `signer_http_in_flight_requests`, `signer_grpc_requests_total`, `signer_grpc_request_duration_seconds` | rate, status/code, latency by route/method | `HttpServerErrors` warning |
| Database | `signer_db_up`, `signer_db_ping_seconds`, `signer_db_pool_*`, `pg_up`, `pg_stat_database_*` | keys, signatures **and the audit log** live here | `SignerDatabaseDown`, `PostgresDown` critical; `SignerDatabasePoolWaiting`, `PostgresDeadlocks` warning |
| Edge proxy | `nginx_up`, `nginx_connections_*`, `nginx_http_requests_total` | UI / API reverse proxy | `NginxDown` warning |
| Runtime | `go_goroutines`, `go_memstats_*`, `process_*` | leaks and saturation | `SignerHighGoroutines` warning |

#### G. The monitoring pipeline itself — *will we actually be told?*
*Typical control: monitoring of the monitoring (NIST CA-7, SI-4; SOC 2 CC4.1/CC7.2).* Listed in the meta-monitoring table in §15.1; plus `Watchdog` (always firing; route to a dead-man's-switch), `TargetDown` (any scrape target down > 1 min) and `PrometheusRuleEvaluationFailing` (rules that silently stopped evaluating).

### 15.6 What is NOT monitored (limits, stated plainly)

| Not monitored | Why / where to look instead |
|---|---|
| **Per-user / per-actor activity as metrics** | High cardinality and privacy. It is in the **audit log** (actor, address, target, reason). Feed the audit trail to a SIEM for per-actor analytics. |
| **Content of signed data, private key material, signatures** | Never exported. Only sizes, counts and digests-in-audit. |
| **Whether *real* verifiers fetch and apply the trust bundle** | Only the canary is observed. The service cannot see offline verifiers. Their freshness must be measured on the verifier side (or via an actor-tagged fetch in the audit log). |
| **Host / container CPU, memory, disk, network** | No node-exporter or cAdvisor in this edition (they behave differently on macOS/Windows Docker). Add them for production (§15.10). |
| **TLS / mTLS / authentication events** | Not implemented in this demo (the `X-Actor` header is not authentication). Add at the gateway and monitor there. |
| **HSM/KMS health** | Not applicable until the `KeyBackend` is replaced by an HSM/KMS backend; then export its health through the same interface. |
| **Anchoring of the audit head hash outside the database** | The chain is verified inside the same database; anchor the head hash externally (§8) and monitor that job. |

### 15.7 First response to the critical alerts

| Alert | Likely cause | First actions |
|---|---|---|
| `SignerAuditChainBroken` | edited/deleted audit row, or restored/partial DB | Preserve the DB; read the signerd log (first bad `seq`); compare with the last externally anchored head hash; treat as an incident |
| `SignerSigningWithoutAudit` | a code path signed without auditing, or audit table blocked | Stop signing; inspect recent signatures vs `audit_events`; check triggers/locks |
| `SignerKeyUnwrapFailure` | wrong `MASTER_KEY_HEX`, restored DB with another key, tampered key row | Restore the correct `.env`/KEK; if unexplained, treat the key as compromised and rotate |
| `SignerSelfVerificationFailure` | memory/hardware fault, crypto-library defect | Halt reliance on new signatures; move to another host; capture logs |
| `SignerNoPrimaryKey` | primary retired/revoked without a replacement | Promote a pending key (UI: Keys → Make primary, or Rotation → Rotate now) |
| `SignerProbeStepFailing` (`sign`/`verify`) | service unhealthy, no primary, DB down | Check `signer_no_primary_key`, `signer_db_up`, logs |
| `SignerProbeStepFailing` (`material`) | a signature does not verify offline with the exported key | Serious: do not trust output; compare key fingerprint and algorithm |
| `SignerProbeStepFailing` (`trust`) / `SignerTrustContinuityBroken` / `SignerTrustRootChanged` | bad/rolled-back/forged bundle, deleted key, root change | Do not accept new bundles; compare against the last good one (`signctl trust verify --previous`) |
| `SignerSigningKeyNotAllowedByBundle` | key signed outside its window or while pending | Check rotation state and the lead-time rule; fix before verifiers reject new signatures |
| `ThanosCompactHalted` | overlapping or corrupt blocks in the bucket | Inspect compactor logs; use `thanos tools bucket verify`; never run two compactors |
| `PrometheusRuleEvaluationFailing`, `PrometheusNotConnectedToAlertmanager`, `AlertmanagerNotificationsFailing`, `MinioDown`, `ThanosSidecarUploadFailing` | monitoring pipeline is degraded | Fix first: alerts and history may be silently missing |

### 15.8 Dashboards (Grafana → folder "ML-DSA Signer")

| Dashboard | For whom | Contents |
|---|---|---|
| **Signer — Security & Compliance** (home) | security / audit / compliance | five rows mirroring §15.5: audit integrity · key lifecycle & custody · crypto-policy enforcement · end-to-end trust (canary) · alerts firing |
| **Signer — Service health (RED)** | operators | rate · errors · duration, SLO burn, API transport, database, proxy, runtime |
| **Monitoring stack** | platform | coverage (targets, Watchdog), Prometheus, Thanos flow (sidecar → MinIO → compactor → store → query), MinIO, Alertmanager |

All 90 panel queries are generated by `observability/grafana/gen_dashboards.py` and syntax-checked with `promtool`.

### 15.9 Thanos in one page

```
Prometheus ──(every 2 h, a finished block)──► Thanos sidecar ──upload──► MinIO bucket "thanos"
                                                                           │        │
                                                   Thanos compactor ◄──────┘        └──────► Thanos store gateway
                                       (merge, downsample 5m/1h, delete beyond retention)           (serves old blocks)
                                                                                                          │
Thanos Query ◄── fresh data (sidecar → Prometheus) ───────────────────────────────────────────────────────┘
     │            old data (store gateway → MinIO)
     ▼
  Grafana
```

* **External labels** `cluster` and `replica` identify the Prometheus; a second replica could be added and Query would de-duplicate on `replica`.
* **Retention** is set on the compactor: 30 days raw, 90 days at 5-minute resolution, 365 days at 1-hour resolution (`docker-compose.yml`). Change to match your evidence-retention policy.
* **Prometheus must not compact beyond 2 h** (`--storage.tsdb.min/max-block-duration=2h`), otherwise the sidecar cannot ship blocks.
* **Not deployed:** Thanos Ruler (rules run in Prometheus) and a Query Frontend.

### 15.10 Production hardening of the monitoring stack

- [ ] Put **authentication and TLS** in front of Grafana, Prometheus, Alertmanager, Thanos Query and MinIO (the demo has none; Grafana runs with anonymous Admin).
- [ ] Replace the demo **MinIO credentials** and bucket with real S3/GCS/Azure credentials from a secret store; enable bucket versioning/object-lock if you need immutable history.
- [ ] Replace the demo **alert receiver** with Slack/PagerDuty/e-mail; route `Watchdog` to a **dead-man's-switch** service.
- [ ] Scrape every **15–30 s** (the demo uses 5 s); run **two Prometheus replicas** with distinct `replica` labels.
- [ ] Add **node-exporter** and **cAdvisor** (or your platform's agents) for host and container resources.
- [ ] **Anchor the audit head hash** to a system outside this database and alert if the anchoring job stops.
- [ ] Set the **cryptoperiod threshold** (`SignerPrimaryKeyPastCryptoperiod`) and `MIN_PUBLISH_LEAD_SECONDS` to your policy; tune `AUDIT_VERIFY_INTERVAL_SECONDS` as the log grows (a full verification is linear in the log).
- [ ] Export per-actor audit events to a **SIEM**; metrics deliberately exclude them.
- [ ] Keep the `/metrics` port (`:9100`) **private** (it is bound to localhost and not routed through the UI proxy).

Useful PromQL for auditors (paste into Grafana Explore or Thanos Query):

```promql
sum by (action) (increase(signer_audit_events_total[90d]))                 # activity by action over a quarter
increase(signer_audit_events_total{action="KEY_REVOKED"}[365d])            # revocations in a year
max_over_time(signer_primary_key_age_seconds[90d])                         # oldest primary key age (cryptoperiod evidence)
sum by (reason) (increase(signer_sign_rejections_total[30d]))              # policy rejections by reason
min_over_time(signer_audit_chain_valid[90d])                               # 1 = chain was intact for the whole period
min_over_time(probe_trust_continuity_ok[90d])                              # 1 = trust bundle never broke continuity
```

### 15.11 What was verified, and what was not

Verified here with the real binaries (the sandbox had no Docker):

* `promtool check rules` on all rule files (**52 alerts + 8 recording rules**), `promtool check config`, and `amtool check-config`; all **90 dashboard queries** parse.
* A **full local rehearsal** with real Prometheus 2.45, Alertmanager, **Thanos 0.35.1** (sidecar → object-store upload, store gateway, compactor, query), the instrumented signer and the canary: Alertmanager received and **delivered** `SignerNoPrimaryKey`, `SignerProbeStepFailing`, `SignerRejectionSpike` and `SignerWeakHashAttempts` to the webhook; a real **block was uploaded** to the bucket; Thanos Query saw both stores and served signer metrics. Every metric referenced by the rules existed in that run **except** the exporter metrics below. One rule that referenced a non-existent Thanos metric was **found and fixed** by this rehearsal.
* Go unit tests for the metric label mapping and the database collector; all earlier tests still pass.

**Not verified:** Docker Compose itself and the container images (not run here); Grafana rendering of the dashboards (queries were syntax-checked, panels were not displayed); metrics from `postgres-exporter`, `nginx-exporter` and **MinIO** (`pg_*`, `nginx_*`, `minio_*`: their names come from those projects' documentation and are used by 6 alert rules and some panels); behaviour of Prometheus 2.53.1 vs the 2.45 used in the rehearsal.
