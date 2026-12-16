# ML-DSA Signer

A small, auditable **post-quantum signing service**: ML-DSA (FIPS 204) keys, a two-call signing API, a guided web UI, a CLI that handles multi-GB files, and a tamper-evident audit trail. Go + Postgres + React, started with one word.

```
./up        # build + start everything, prints the localhost URLs
./down      # stop (data kept)
./clean     # stop and delete ALL data + images
```

> ⚠️ **Demo key storage.** Private ML-DSA keys are stored **in Postgres** (AES-256-GCM-wrapped seeds) so the demo runs with nothing but Docker. **Production signing keys belong in an HSM/KMS.** The code has one seam for that — [`KeyBackend`](backend/internal/service/backend.go) — see [Moving keys to an HSM](#moving-keys-to-an-hsm).

---

## Contents
1. [Quick start](#1-quick-start) · 2. [Guided tour](#2-guided-tour-first-10-minutes) · 3. [Architecture](#3-architecture) · 4. [Which mode? Which hash?](#4-which-mode-which-hash) · 5. [What exactly is signed](#5-what-exactly-is-signed) · 6. [API](#6-api) · 7. [Verifying elsewhere](#7-verifying-elsewhere-offline) · 8. [Tracking & audit](#8-tracking--audit) · 9. [Key rotation & continuity](#9-key-rotation--continuity) · 10. [The state machine, made visual](#10-the-state-machine-made-visual) · 11. [Configuration](#11-configuration) · 12. [Layout & tests](#12-project-layout--tests) · 13. [Production checklist](#13-production-checklist) · 14. [Troubleshooting](#14-troubleshooting)

> **Lost? Start with the Guided demo tab.** It is a five-minute, in-browser walkthrough of the whole key lifecycle (create, sign, publish the next key, let verifiers catch up, rotate, keep old signatures valid, handle a compromise). It needs no server and touches no real keys; every step links to the real screen so you can repeat it for real. To find anything later, use the **search box** at the top of every screen (autocomplete over signatures, keys and verifiers) or the **Find** page.
>
> **Every question answered:** the app has a **Questions & answers** page (and [docs/QUESTIONS.md](docs/QUESTIONS.md)) with all 79 questions from the coverage review, a plain answer, an honest status (covered / partly / not covered) and the screen that handles it. The table in [§9](#coverage-checklist-what-to-ask-of-an-ml-dsa-signing-service) is a summary of it.
>
> **New in 1.2** — the *continuity layer*: [two kinds of continuity](#two-kinds-of-continuity-use-the-right-words) · [trace any signature](#traceability-which-key-signed-this-and-was-it-valid) · [never miss a change](#never-miss-a-change-verifiers-readiness-notices-impact-preview) · [coverage checklist](#coverage-checklist-what-to-ask-of-an-ml-dsa-signing-service)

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

**Step 5 — Find things.** The search box (top of every screen) autocompletes over signatures, keys and verifiers: type a file name, a service, who signed it, a key label, a request id or the first characters of a hash. **Find** adds a date range and *“Which key was in service on a given day?”*. Open any signature there to see its key and whether it is still valid.

**Step 6 — Find your way (Start here, Questions & answers).** **Start here** begins with “What do you want to do?”: sign something, rotate safely, check an old signature, handle a compromise, or find out what you are missing. **Questions & answers** answers every coverage question and says plainly what is not covered. Each screen links to the questions it answers.

**Step 7 — See what needs your attention (Notices, Verifiers).** **Notices** is the inbox: what changed, what is coming, what to do and by when (the sidebar badge counts warnings). **Verifiers** lists who relies on the trust bundle and whether each one has caught up. Click a signature in **Signatures** to see its *trace*: which key, whether that key was allowed to sign at the time, whether the math is right, and whether a verifier would accept it today.

**Then look at Audit trail** and press **Verify hash chain**. When you are ready for rotation, read [§9](#9-key-rotation--continuity), open **Rotation** (live graph, manual / automatic / halt) and **Trust bundle** (the state machine and a verifier simulator); [§10](#10-the-state-machine-made-visual) explains the logic.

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

### Continuity & traceability API (REST/JSON only)

| Method | Path | Returns |
|---|---|---|
| GET | `/v1/signatures/trace?signatureId=` | key lifecycle record, three separate verdicts, timeline, notes |
| GET | `/v1/keys/impact?keyId=&action=rotate\|retire\|revoke[&compromiseSince=RFC3339]` | usage of the key, consequences, warnings |
| GET | `/v1/search?q=&from=&to=&limit=` | signatures, keys and verifiers matching all words (file name, service, actor, reason, labels, request id, key label/fingerprint, hash prefix), optionally within a date range (`2026-03-05` or RFC 3339) |
| GET | `/v1/keys/at?time=` | which key was primary at that moment, and which older keys were still allowed to sign |
| GET | `/v1/readiness` | is it safe to rotate: pending key, every verifier's status, verdict |
| GET | `/v1/notices` | prioritised notices (what, do this, deadline) + recent changes |
| GET / POST | `/v1/consumers` | list / register verifiers (`name`, `kind`, `contact`, `description`) |
| POST | `/v1/consumers/remove` | stop tracking a verifier |

Verifiers identify themselves on `GET /v1/trust-bundle` with `X-Consumer: <name>` (gRPC: `x-consumer` metadata). Names are 1-63 characters: letters, digits, `.`, `_`, `-`.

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
`key list|create|rotate` and `trust fetch|verify` cover [rotation](#9-key-rotation--continuity). `trust fetch --consumer <name>` (or `SIGNCTL_CONSUMER`) also tells the service which verifier fetched the bundle, so it can tell you who has caught up. `sign` streams the file through the hash (constant memory, progress shown), sends **only the digest**, then writes `big.iso.mldsa.json`.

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

## 9. Key rotation & continuity

**The promise:** you can replace the signing key at any time — scheduled or emergency — **without stopping signing and without invalidating anything already signed.**

Four ideas make that true:

| Idea | What it means | Why it gives continuity |
|---|---|---|
| **One primary key** | `Sign` with an **empty `key_id`** signs with whichever key is the primary *right now*. | Callers never hard-code a key, so a rotation needs **zero client changes**. |
| **Publish before use** | The next key is created as **Pending** and appears in the signed trust bundle *before* it signs anything. | Every verifier already trusts it on cutover day. No "unknown key" failures. |
| **Overlap window** | At rotation the old key becomes **Retiring**: it may keep signing until `signing_not_after`. | In-flight CI jobs and callers that pinned the old key finish normally; they get a warning telling them to switch. |
| **Never delete** | Old keys stay in the bundle as **Retired** (verify-only), forever. | Every signature ever made stays verifiable. |

### Two kinds of continuity (use the right words)

"Continuity" means two different guarantees. Mixing them up is the most common source of confused rotation designs, so this README uses exactly these two terms and nothing else. (*"Signature service continuity" is ambiguous; avoid it.*)

| Term | Question it answers | What provides it here |
|---|---|---|
| **Signing service continuity** | Can we keep **producing** signatures during rotation, failover or maintenance? | One primary key (callers omit `key_id`), publish-before-use, overlap window, refusing to sign (never falling back to a distrusted key) when no valid primary exists. |
| **Signature validation continuity** | Do signatures made under **old** keys keep **validating** after rotation? | Old public keys are never deleted from the trust bundle (retired = verify-only); revocation is a tombstone with a compromise window; verifiers reject bundles that drop keys (`--previous`). |

So the correct phrase for "old signatures still validate after a key rotation" is **signature validation continuity**. An existing signature does not need the old *private* key. It needs the old *trusted public key* and enough status information (state, signing window, revocation, compromise window).

### Traceability: which key signed this, and was it valid?

A signature is only evidence if, years later, you can answer three **separate** questions about it. The service answers them for every signature (`GET /v1/signatures/trace`, or click a row in **Signatures**):

| Question | Verdict | How it is decided |
|---|---|---|
| **Was the key allowed to sign at that moment?** | *key valid at signing* | The signature time is inside the key's signing window (`signing_not_before` … `signing_not_after`); also reports whether it was the primary or inside an overlap window. |
| **Is the signature mathematically right?** | *cryptographic* | Re-verified from the stored digest (HashML-DSA). Pure ML-DSA signatures sign the whole message, which the service does not keep, so they show *not checked*: verify them on **Verify** with the original bytes. |
| **Would a verifier accept it today?** | *accepted now* | The same rules `signctl verify --trust` applies to the current bundle: revocation, compromise window, allowed hash, context. |

They can disagree, on purpose. A key retired by routine rotation leaves every old signature *accepted*; a revoked key distrusts only signatures inside its compromise window while the math of the others stays intact.

Every trace also returns the key's **lifecycle record**: key ID, algorithm, fingerprint, trusted-from / trusted-until, the trust version at which verifiers first learned of the key (`published_trust_version`), **why it stopped** (`rotated` = routine, `retired` = manual, `revoked` = incident, plus the recorded reason), what it supersedes / was superseded by, and a **timeline** (published → primary → signed → handover → window closed → revoked). The "why it stopped" field is recorded when the change happens (table `key_lifecycle`), never reconstructed later, because a key retired on schedule and one retired after a suspected leak look identical in the signatures themselves.

The binding between signature and key is: signature record → `key_id` → fingerprint → lifecycle → audit events (hash-chained, with `audit_seq` on the signature). Combine that with the `context` string (domain separation, up to 255 bytes) and a signature made for one use cannot be replayed as another.

### Never miss a change: verifiers, readiness, notices, impact preview

The aim: **nobody should learn about a key change from a failed verification.** Four mechanisms, all visible in the UI:

1. **Verifier registry (Verifiers page).** A verifier names itself when it fetches the trust bundle: `X-Consumer: release-gate` (REST), `x-consumer` metadata (gRPC) or `signctl trust fetch --consumer release-gate`. Unknown names are registered automatically on first fetch; you can also register one by hand with a contact and description. For each the service tracks the last check-in and the trust version it holds, and classifies it as **Up to date**, **Behind** (does not hold the version that lists the next key), **Failing closed** (its copy of the bundle has expired) or **Never fetched**.
2. **Rotation readiness (Rotation and Verifiers pages, `GET /v1/readiness`).** "Is it safe to rotate?" compares every verifier with the trust version that first published the pending key and with `MIN_PUBLISH_LEAD_SECONDS`. Verdicts: *safe*, *wait* (names who is late), *unknown* (no verifiers registered) or *no next key yet*. It advises; it never blocks (the lead-time rule is the only enforced gate).
3. **Impact preview before every destructive step (Keys page, `GET /v1/keys/impact`).** Rotate, Retire and Revoke each show, before you confirm: how many signatures the key made (and in the last 30 days), which services and actors used it, whether it is the primary, whether a replacement exists, how many verifiers are behind and, for revocation, **how many signatures fall inside the compromise window and need re-signing**.
4. **Notices (Notices page and sidebar badge, `GET /v1/notices`).** A prioritised inbox where every item has a *what*, a *do this* and a *deadline*:

| Notice | Severity | Next step it gives |
|---|---|---|
| No primary key (signing unavailable) | critical | promote the pending key / create one |
| A verifier is failing closed | critical | make it fetch the bundle |
| Rotation overdue / due within 1 day | critical / warning | rotate; publish the next key now |
| Rotation due in 7 or 30 days | info | publish the next key early |
| Old key stops signing in *N* | info → warning (< 1 h) | switch callers that pinned it |
| Next key not yet seen by *k* of *n* verifiers | warning | ask them to re-fetch, or wait |
| Rotation halted | warning | resume when the freeze ends |
| Key revoked (last 30 days) | warning | re-sign what is inside the compromise window |
| No verifiers registered / one never fetched | info | register or connect them |

"Rotation due" comes from the automatic schedule or, otherwise, from the primary key's age against `KEY_MAX_AGE_DAYS`. Below the inbox, **What changed recently** lists key and rotation events, each with a plain-language "what it means for you".

**What this does not do (yet).** Notices are pulled (UI badge, REST) and are not pushed by email, chat or webhook; poll `GET /v1/notices` from your monitoring if you need that. The continuity API is REST/JSON only; there is no gRPC twin. The registry shows who has *fetched* a bundle, not that they *applied* it, which is why verifiers should fetch with their name on the same code path that loads the bundle.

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

### Coverage checklist: what to ask of an ML-DSA signing service

> The full question-by-question answers are in [docs/QUESTIONS.md](docs/QUESTIONS.md) and in the app (**Questions & answers**). The table below is only a summary.

Use this to review this service, or any other. Status is what **this repository** does today: ✅ implemented and tested · 🟡 partial · ⬜ not covered (out of scope for a demo, or listed in the [production checklist](#13-production-checklist)).

| # | Area | Question | Status | Where / note |
|---|---|---|---|---|
| 1 | Scope | Which parameter sets? | ✅ | ML-DSA-44 / 65 / 87 |
| 1 | | Pure or pre-hash? which hash and encoding? | ✅ | both; HashML-DSA with SHA-2/SHA-3/SHAKE, OID bound into M′ ([§5](#5-what-exactly-is-signed)) |
| 1 | | Is `ctx` used and bound to the use case? | 🟡 | supported (≤ 255 bytes), recorded, default per environment; binding to a tenant is the caller's convention |
| 1 | | Deterministic or hedged? | ✅ | `DETERMINISTIC_SIGNING` (default hedged) |
| 1 | | Raw keys, certificates, or both? | 🟡 | raw keys only; not a CA |
| 1 | | Hybrid / dual signatures? | ⬜ | not supported |
| 1 | | Compliance regime | 🟡 | FIPS 204 algorithm (circl); no FIPS 140-3 validated module |
| 2 | Key lifecycle | Generation: HSM? seed? entropy? | 🟡 | seed from the OS CSPRNG inside the service; HSM via the `KeyBackend` seam |
| 2 | | Backup / restore / zeroize | 🟡 | Postgres backups + wrapping-key custody; no destroy operation |
| 2 | | Who approves create / rotate / revoke? | ⬜ | single actor, audited; no dual control |
| 2 | | IDs, versions, validity, purpose | ✅ | key ID, label, signing window, lifecycle record (`purpose` = label) |
| 2 | | Routine rotation schedule; emergency triggers | ✅ | manual / automatic / halt; `KEY_MAX_AGE_DAYS` notices; revoke with compromise window |
| 2 | | Retention of old public keys | ✅ | never deleted |
| 3 | Rotation | New key trusted before it signs? | ✅ | Pending + `MIN_PUBLISH_LEAD_SECONDS` |
| 3 | | Overlap; which key signs what | ✅ | Retiring window; empty `key_id` = primary |
| 3 | | Dual signing during transition | ⬜ | not needed here; pinned callers keep working during overlap |
| 3 | | How are verifiers told? | ✅ | signed trust bundle + Verifiers/readiness |
| 3 | | Rollback | ✅ | rotate forward to a fresh key (a used key is never re-promoted) |
| 3 | | Multi-tenant / region / HSM failover | ⬜ | one instance, one primary |
| 4 | Signing | Key selection | ✅ | by `key_id` or primary |
| 4 | | AuthN/AuthZ on callers | ⬜ | demo `X-Actor` only |
| 4 | | Idempotency of duplicate requests | 🟡 | `request_id` is recorded, not de-duplicated |
| 4 | | Rate limits / quotas / backpressure | ⬜ | |
| 4 | | Key unavailable: safe fallback? | ✅ | fails loudly; never falls back to a retired or revoked key |
| 4 | | Audit with key, caller, ctx, result | ✅ | hash-chained, append-only |
| 5 | Validation continuity | Historical key for every signature? | ✅ | `key_id` → bundle / verification material |
| 5 | | Revocation: compromise vs routine | ✅ | compromise window; routine retire never invalidates |
| 5 | | Timestamping / long-term validation | ⬜ | signing time is server-asserted (audit); no RFC 3161 token |
| 5 | | Verifiers prevented from deleting old keys | ✅ | `signctl trust verify --previous` |
| 5 | | Tested against every previous key version | ✅ | `TestRotationContinuity`, `TestTraceAcrossRotationAndRevocation` |
| 6 | Security | Keys in an HSM | ⬜ | seam only |
| 6 | | Side channels, fault injection | ⬜ | inherited from circl |
| 6 | | Logs protected and retained | ✅ | DB triggers + hash chain; anchor the head externally |
| 6 | | Separation of duties | ⬜ | |
| 7 | Operations | HA / DR | ⬜ | single instance |
| 7 | | Monitoring of key age, usage | 🟡 | Notices + counts; no metrics endpoint |
| 7 | | Runbooks and drills | 🟡 | runbooks below; rehearse them |
| 7 | | Tell customers of key changes | 🟡 | in-app Notices and Verifiers; no push |
| 8 | Tests | Official ML-DSA vectors | 🟡 | inherited from upstream circl; not re-run here |
| 8 | | Negative tests | ✅ | wrong context / hash / key, tampered content |
| 8 | | Independent-implementation interop | ⬜ | see the production checklist |
| 8 | | End-to-end sign → publish → rotate → verify old and new | ✅ | service tests against Postgres |
| 8 | | Compromise: revoke, stop signing, distrust window | ✅ | |
| 8 | | Concurrency / load / failover | ⬜ | |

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
| `AUTO_ROTATION_MIN_SECONDS` | 1 | smallest automatic-rotation interval the API accepts (demo friendly; use hours/days in production) |
| `MIN_PUBLISH_LEAD_SECONDS` | 0 | a key must be Pending this long before it can become primary (0 = no wait; production: more than your verifiers' bundle cache time, e.g. 86400). Emergency override is audited. |
| `KEY_MAX_AGE_DAYS` | 90 | recommended maximum age of the primary key; drives the 30 / 7 / 1-day "rotation due" notices (0 = off) |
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
                          continuity.go  verifiers, readiness, impact preview, notices
                          trace.go       per-signature trace (key lifecycle + three verdicts)
  internal/store          Postgres, migrations, audit hash chain, rotation + trust version
  internal/trust          signing-<env>.json format, verifier rules, cross-version continuity check (+ tests)
frontend/src/verifier.js  the same rules as ordered gates for the simulator (+ verifier.test.mjs parity test)
  internal/httpapi        REST ↔ same service
  gen/signer/v1           generated protobuf/gRPC code
  third_party/circl       trimmed cloudflare/circl v1.6.1 + 2-function patch (see PATCH.md)
frontend/                 React (Vite) UI, streaming hashing in src/hashing.js; src/continuity.jsx = impact, trace, readiness
docs/                     screenshots used by this README
```

```bash
cd backend && go test ./internal/mldsa ./internal/keywrap ./internal/trust    # crypto + verifier-rule unit tests
node frontend/src/demoSim.test.mjs                               # the Guided demo's rules (no server needed)
TEST_DATABASE_URL='postgres://signer:signer@localhost:8483/signer?sslmode=disable' go test ./internal/service   # needs the running stack's Postgres (use a scratch DB)
```

Regenerate stubs after editing the proto: `protoc -I proto --go_out=backend/gen --go_opt=paths=source_relative --go-grpc_out=backend/gen --go-grpc_opt=paths=source_relative proto/signer/v1/signer.proto`.

### About the Cloudflare circl patch
Upstream circl exposes **pure** ML-DSA only. HashML-DSA signs a different `M′` (prefix `0x01`, OID, digest), so `third_party/circl` adds one file per parameter set exporting `SignInternalTo` / `VerifyInternal` — circl's own `Sign_internal`/`Verify_internal` (already tested upstream against NIST ACVP), just exported. All `M′` construction lives in [`hashmldsa.go`](backend/internal/mldsa/hashmldsa.go), which is small enough to review in minutes. Details: [`PATCH.md`](backend/third_party/circl/PATCH.md). If circl adds a native HashML-DSA API, delete the `replace` in `go.mod`.

---

## 13. Production checklist

- [ ] **Private keys in an HSM/KMS** (implement `KeyBackend`). Remove `MASTER_KEY_HEX`. Move the **trust root** offline/HSM too.
- [ ] **Rotation schedule** (e.g. automatic every 90 days) with `MIN_PUBLISH_LEAD_SECONDS` > your verifiers' bundle cache time; overlap longer than your longest job. Rehearse **Halt** and the emergency override.
- [ ] **Register every verifier** (Verifiers page) and make each fetch the bundle with its `X-Consumer` name; wire `GET /v1/notices` into your alerting so warnings reach a human (they are not pushed).
- [ ] **Retention**: keep old public keys, bundles and audit events at least as long as signatures may need validating; add trusted timestamping if signatures must outlive the service.
- [ ] **Lock the supply chain**: no `go.sum` is committed (the Docker build runs `go mod tidy`) and base images are not pinned by digest. Run `go mod tidy`, commit `go.sum`, pin images.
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
