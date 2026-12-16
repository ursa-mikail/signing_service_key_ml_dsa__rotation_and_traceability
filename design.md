# Design: ML-DSA signing service

> Generated from `frontend/src/questions.js` by `node scripts/gen-design-md.mjs`. The same questions and answers appear in the app under **Questions & answers**, and in [docs/QUESTIONS.md](docs/QUESTIONS.md).
> Status of this design: **79 questions: 34 covered, 30 partly covered, 15 not covered.** This is a demonstration-grade service; the open items are listed in the [design backlog](#design-backlog).

## 1. What this service is for

Signing with ML-DSA (FIPS 204) so that signatures keep their value across key changes. Two problems matter, and they are different:

| Term | Meaning | What provides it |
|---|---|---|
| **Signing service continuity** | We can keep *producing* signatures during rotation, failover or maintenance. | One primary key, publish-before-use, an overlap window, refusing to sign rather than falling back to an untrusted key. |
| **Signature validation continuity** | Signatures made under *old* keys keep *validating* after rotation. | Old public keys and their status are never deleted; revocation is a time window; verifiers reject a bundle that drops keys. |

"Signature service continuity" is ambiguous and is not used. An old signature does not need the old private key; it needs the old trusted public key and enough status information.

## 2. Design principles

1. **Publish before use.** A new key is listed in the signed trust bundle as Pending before it can sign.
2. **Never delete verification material.** Old public keys, bundles and audit events stay; retirement only stops signing.
3. **Key validity is not signature validity.** For any signature, answer three questions separately: was the key allowed to sign then, is the math right, would a verifier accept it today.
4. **Fail loudly, never fall back.** No primary key, or a retired, revoked or pending key, means the sign request fails with an instruction. There is no fallback key.
5. **Record when it happens.** Why a key stopped (rotated, retired, revoked), the trust version that first published it and every action are written at the time, never reconstructed.
6. **Roll forward, never back.** A bad rotation is fixed by publishing and promoting a fresh key. Only Pending keys can be promoted.
7. **Nobody learns of a change from a failed verification.** Verifiers check in, readiness is shown before rotating, impact is previewed before risky actions, and notices carry a next step and a deadline.
8. **Say what is not covered.** Gaps are visible in the app and in this document.

## 3. Architecture in one page

- **signerd** (Go): the signing service. gRPC and REST over one service layer. Keys are ML-DSA seeds, stored wrapped (AES-256-GCM, bound to the key ID) in Postgres.
- **Postgres**: keys, signatures, audit events (append-only by trigger and SHA-256 hash-chained), key lifecycle records, verifier registry.
- **Trust bundle**: a signed document listing every key with its state, signing window and revocation, plus default context and hash policy. It is signed by a separate trust-root key that is never listed inside it. Verifiers pin the root fingerprint.
- **signctl** (CLI): signs large files by streaming the hash, fetches and verifies the trust bundle (`--previous` rejects deleted keys, `--consumer` names the verifier).
- **Web UI** (React): Guided demo (standalone simulation), Start here, Find (search with autocomplete), Notices, Keys, Rotation, Verifiers, Sign, Signatures (with trace), Verify, Trust bundle, Audit trail, Questions & answers.
- **Continuity layer** (REST/JSON): `/v1/signatures/trace`, `/v1/keys/impact`, `/v1/readiness`, `/v1/notices`, `/v1/consumers`, `/v1/search`, `/v1/keys/at`.

Key lifecycle: **Pending → Active (primary) → Retiring (overlap) → Retired**, or **→ Revoked** from any signing state. A key can only enter Active from Pending.

## 4. Questions and answers by area

Each section gives the design rule, then every question with its answer, a status and where in the app it is handled.

### 1. Scope and algorithm choices

**Design rule.** Support all three parameter sets and both signing modes. Bind every signature to a context string. Never claim a compliance level the implementation does not have.

**Q1. Which ML-DSA parameter sets are supported: ML-DSA-44, -65, -87?**

✅ *Covered.* All three. You choose one per key when you create it; ML-DSA-65 is the recommended default. _(App: Keys)_

**Q2. Is the service signing pure ML-DSA or pre-hash ML-DSA? If pre-hash, which hash and encoding?**

✅ *Covered.* Both. Pure ML-DSA signs the whole message (small objects). HashML-DSA signs the hash: SHA-2, SHA-3 or SHAKE variants. The hash OID (DER-encoded) and the digest are inside the signed bytes M′, so the hash choice cannot be swapped later. A strength policy refuses hashes weaker than the key (ENFORCE_HASH_STRENGTH). _(App: Sign)_

**Q3. Is the ctx context string used? How is it bound to the application/tenant/use case?**

🟡 *Partly covered.* Used and recorded on every signature (up to 255 bytes, inside the signed bytes). The default is mldsa-signer/<environment>/v1 and it is published in the trust bundle so verifiers can require it. Binding a context to a tenant or application is by convention: the caller chooses it, the service does not map callers to contexts. _(App: Sign)_

**Q4. Is signing deterministic or hedged? What is the policy and test coverage for both?**

🟡 *Partly covered.* Hedged (fresh randomness) by default, which is the FIPS 204 default. DETERMINISTIC_SIGNING=true switches to deterministic. The automated tests exercise hedged mode; deterministic mode is not separately tested.

**Q5. Are keys represented as raw ML-DSA keys, certificates, or both? What certificate/profile format?**

🟡 *Partly covered.* Raw keys only (public key as PEM, with a SHA-256 fingerprint). You can sign a certificate’s bytes as an attestation, but the service is not a CA: it issues no X.509 certificates and defines no certificate profile. _(App: Keys)_

**Q6. Are hybrid signatures or dual signatures required during migration?**

⬜ *Not covered.* Not supported. During rotation old and new keys overlap, but each signature has one key. If you need classical + ML-DSA together, run both signers and store both signatures.

**Q7. What compliance regime applies: FIPS 204, FIPS 140-3/HSM, internal policy, contracts?**

🟡 *Partly covered.* The algorithm follows FIPS 204 (Cloudflare circl, tested upstream against NIST vectors). The service is NOT a FIPS 140-3 validated module and keys are not in an HSM, so it cannot satisfy a requirement for validated cryptography as shipped.

### 2. Key lifecycle and key management

**Design rule.** A key has one recorded life: created, published, primary, overlapping, retired or revoked, with the reason written at the moment of change. Nothing is ever deleted.

**Q1. How are ML-DSA keys generated? Inside an HSM? From a seed? Entropy source and audit?**

🟡 *Partly covered.* From a 32-byte seed read from the operating system’s secure random generator inside the service. The seed is stored wrapped (AES-256-GCM, bound to the key ID). Every creation is an audit event. HSM generation is a prepared seam (KeyBackend) but not implemented. _(App: Keys)_

**Q2. How are private keys backed up, restored, replicated, and zeroized?**

🟡 *Partly covered.* Backed up with the Postgres database (wrapped seeds). Whoever holds MASTER_KEY_HEX can unwrap them, so back that key up separately: lose it and the keys are unusable. There is no replication logic and no zeroization or destroy operation.

**Q3. Who can approve key creation, activation, rotation, revocation, and destruction?**

⬜ *Not covered.* Anyone who can reach the API can do all of them. The actor is recorded in the audit trail but the name is NOT authenticated (demo X-Actor header). There is no approval workflow or dual control. Put real authentication in front and add approvals before production. _(App: Keys)_

**Q4. How are key IDs, versions, owners, purposes, and validity periods represented?**

🟡 *Partly covered.* Readable key ID, label, creator, algorithm, SHA-256 fingerprint, state and a signing window (from / until). "Purpose" is only the label, and there is no tenant or owner model beyond the creator. _(App: Keys)_

**Q5. What is the routine rotation schedule, and what triggers emergency rotation?**

✅ *Covered.* Rotate by hand, on an automatic interval, or halt rotation. KEY_MAX_AGE_DAYS (default 90) drives warnings 30, 7 and 1 day before a rotation is due. Emergency: revoke with a compromise start time and promote a pending key, using the audited override of the publish lead time. _(App: Rotation)_

**Q6. What happens on suspected key compromise versus routine rotation?**

✅ *Covered.* Routine: the old key becomes Retiring, then verify-only; every signature it made stays valid. Compromise: you revoke it with a reason and a compromise start time. Signatures from before that time stay trusted, signatures from after it are distrusted. The signature trace shows which case applied. _(App: Keys)_

**Q7. How long must old public keys and certificates be retained?**

✅ *Covered.* The service never deletes keys, trust bundles or audit events, so the technical answer is forever. The legal or audit retention period is yours to set; make sure backups last at least that long.

**Q8. How are old private keys protected after they stop signing, and when are they destroyed?**

🟡 *Partly covered.* A retired or revoked key can never sign again (enforced by the service) but its wrapped seed stays in the database exactly like the others. There is no destruction step. Decide your destruction policy and implement it in your key backend or HSM. _(App: Keys)_

### 3. Key rotation design

**Design rule.** Publish before use, overlap while running, roll forward never back. A verifier must be able to learn a key before that key signs.

**Q1. Is the new public key published and trusted before the new private key starts signing?**

✅ *Covered.* Yes: a new key is created Pending and appears in the signed trust bundle before it can sign. MIN_PUBLISH_LEAD_SECONDS can require it to have been published for a minimum time. _(App: Rotation)_

**Q2. Is there an overlap period with both old and new keys active?**

✅ *Covered.* Yes. At cutover the old key becomes Retiring and may keep signing for the overlap you choose (default 24 h in the UI), so in-flight jobs finish. _(App: Keys)_

**Q3. Which requests are signed with the old key versus the new key?**

✅ *Covered.* A Sign call with no key ID uses whichever key is primary at that moment. A caller that pins the old key ID keeps getting it during the overlap, with a warning, and is refused afterwards. _(App: Sign)_

**Q4. Is dual signing needed during transition? Who validates both signatures?**

⬜ *Not covered.* Not needed here and not offered: the overlap window plus publish-before-use means verifiers already trust the new key at cutover.

**Q5. How are verifiers told about the new key?**

✅ *Covered.* Through a signed trust bundle (signing-<env>.json + signature) that verifiers fetch. Verifiers that name themselves are tracked, so you can see who has the version that lists the new key. _(App: Verifiers)_

**Q6. How are old public keys and certificates kept available for validation?**

✅ *Covered.* Old keys stay in the bundle forever as Retired (verify-only). A verifier using --previous rejects any bundle that deletes a key or un-revokes one. _(App: Trust bundle)_

**Q7. What is the rollback plan if the new key is misconfigured or compromised?**

✅ *Covered.* Roll forward, never back: publish another new key and promote it. A key can only be promoted from Pending, so a used key is never re-promoted. A compromised new key is revoked like any other. _(App: Keys)_

**Q8. How does rotation work across multiple tenants, regions, HSMs, and failover replicas?**

⬜ *Not covered.* It does not. This is one service instance with one primary key and one trust root. Multi-tenant, multi-region or replicated rotation needs a design of its own.

**Q9. How do you avoid a "rotation gap" where signatures are issued under a key verifiers do not yet trust?**

✅ *Covered.* Three layers: publish-before-use (Pending), the minimum publish lead time, and the readiness check that lists which verifiers have not yet fetched the bundle that contains the new key. The readiness check is advice, only the lead time is enforced. Verifiers also refuse signatures from a key that was still Pending. _(App: Rotation)_

### 4. Signing service behavior

**Design rule.** Sign only with a key that is allowed to sign right now, and fail loudly otherwise. Record everything about the request; sign only what must never be replayed elsewhere.

**Q1. How does the service select the signing key: by tenant, purpose, key ID, policy, or version?**

🟡 *Partly covered.* By key ID, or the current primary when none is given (recommended). There is no routing by tenant, purpose or policy. _(App: Sign)_

**Q2. Is the signing request authenticated and authorized? Can a caller request a specific key version?**

⬜ *Not covered.* No authentication or authorization: the caller name is an unverified header. Any caller can pin any key that is still allowed to sign. Add mTLS or OIDC and per-key permissions before production.

**Q3. Is the request bound to a context, tenant, payload type, and timestamp to prevent replay/misuse?**

🟡 *Partly covered.* Only the context and the content (or its digest) are inside the signed bytes. Target name, type, service, caller and time are recorded in the audit trail but are NOT signed. Anything that must not be replayed elsewhere belongs in the context or the content. _(App: Sign)_

**Q4. Is signing idempotent? How are duplicate requests handled?**

🟡 *Partly covered.* A request ID is recorded, but duplicates are not detected: sending the same request twice produces two signatures.

**Q5. How are concurrency, rate limits, quotas, and backpressure handled?**

⬜ *Not covered.* Only a maximum message size. There are no rate limits, quotas or backpressure; add them in front of the service.

**Q6. What happens when the HSM/key is unavailable? Is there a fallback key, and is that safe?**

✅ *Covered.* Signing fails with a clear error. There is deliberately no fallback: the service never signs with a retired, revoked or pending key, and with no primary it tells you to create or promote one. _(App: Notices)_

**Q7. Are signing operations audited with key ID, request ID, caller, context, and result?**

✅ *Covered.* Yes, including rejected attempts (SIGN_REJECTED). Events are chained with SHA-256 so edits or deletions are detectable. _(App: Audit trail)_

**Q8. How are errors returned without leaking key material or side-channel information?**

🟡 *Partly covered.* Internal failures return a generic message and log the detail server-side; seeds never appear in responses. Resistance to timing and other side channels is whatever the underlying library provides and has not been assessed here.

### 5. Signature validation continuity

**Design rule.** Old signatures need the old public key and its status, not the old private key. Keep both forever, and treat revocation as a window, not a switch.

**Q1. Can verifiers discover and trust the correct public key for every historical signature?**

✅ *Covered.* Every signature record names its key; the verification bundle for a signature contains that key, and the trust bundle lists all keys ever used. Verifiers pin the trust root fingerprint. _(App: Signatures)_

**Q2. Are old public keys retained at least as long as signatures may need validation?**

✅ *Covered.* Never deleted, see "How long must old public keys be retained". _(App: Trust bundle)_

**Q3. How are revocation status, CRL/OCSP, certificate expiry, and trust-anchor updates handled?**

🟡 *Partly covered.* There are no certificates, so no CRL/OCSP. Revocation lives in the signed trust bundle, which has an expiry (TRUST_TTL_HOURS) and an ever-increasing version to stop rollback. The trust root key itself cannot be rotated yet. _(App: Trust bundle)_

**Q4. Is timestamping or long-term validation required for signatures that outlive the certificate/key?**

⬜ *Not covered.* Not provided. The signing time is the service’s own clock (audit trail), not a trusted timestamp. If signatures must outlive the service, add RFC 3161 timestamps.

**Q5. What happens to old signatures if a key is revoked for compromise versus retired normally?**

✅ *Covered.* Retired normally: all stay valid. Revoked: only signatures made inside the compromise window are distrusted; with no window given, all of that key’s signatures are. _(App: Signatures)_

**Q6. Are verifiers tested against signatures produced by every previous key version?**

✅ *Covered.* The service tests sign under a key, rotate, and verify the old signature again, including after revocation. Your own verifiers need the same test: keep a signature from every key and check it on each release.

**Q7. How are trust-store updates distributed, and how do you prevent verifiers deleting old keys too early?**

✅ *Covered.* Through the signed bundle. signctl trust verify --previous rejects a new bundle that drops a key or un-revokes one, and --min-version rejects an older bundle. _(App: Trust bundle)_

**Q8. If a key is compromised, what is the policy for signatures made under it? Re-sign? Timestamp? Notify? Invalidate?**

🟡 *Partly covered.* Invalidate: signatures inside the window are distrusted. The Revoke screen shows how many, a Notice tells you to re-sign them, and the Signatures page can filter by key. Re-signing and notifying the people who hold those signatures are manual. _(App: Keys)_

### 6. Security and implementation coverage

**Design rule.** Be explicit that this is a software-key demo. Every control that needs hardware, separation of duties or supply-chain pinning is listed as a gap, not implied.

**Q1. Are ML-DSA private keys protected in an HSM or equivalent boundary?**

⬜ *Not covered.* No. Wrapped seeds live in Postgres. This is a demo setting; use an HSM or KMS via the KeyBackend seam.

**Q2. Are side-channel, fault-injection, and randomness requirements addressed?**

🟡 *Partly covered.* Randomness: hedged signing uses fresh random bytes. Side-channel and fault-injection resistance are inherited from the library and were not evaluated.

**Q3. Are seed handling, key import/export, and zeroization covered?**

🟡 *Partly covered.* Seeds are wrapped and bound to their key ID. There is no import or export API (good) and no zeroization step.

**Q4. Is the implementation FIPS-validated or using a validated module where required?**

⬜ *Not covered.* No.

**Q5. Are dependencies, firmware, and HSM supply chain controlled?**

🟡 *Partly covered.* The crypto library is vendored with a documented small patch. But no go.sum is committed (the Docker build runs go mod tidy) and base images are not pinned by digest, so dependency hashes are not locked. Fix: run go mod tidy, commit go.sum, pin images. There is no HSM or firmware here.

**Q6. Are logs and audit records protected and retained?**

✅ *Covered.* Database triggers refuse update, delete and truncate on the audit and signature tables, and every event is hash-chained (Verify hash chain). A database superuser could still bypass triggers, so anchor the latest chain hash outside the database. _(App: Audit trail)_

**Q7. Is there separation of duties between key administrators and signing-service operators?**

⬜ *Not covered.* No roles exist. Everyone with API access can administer keys and sign.

### 7. Availability and operations

**Design rule.** Rotation must not need downtime. Make state visible (keys, age, who is behind) and rehearse the incident paths.

**Q1. What is the HA/DR design for the signing service and HSM?**

⬜ *Not covered.* None: one service instance and one database.

**Q2. Can the service sign during a regional failure, HSM failover, or key rotation?**

🟡 *Partly covered.* During rotation: yes, that is the point of publish-before-use and the overlap. During a failure of the host or database: no. _(App: Rotation)_

**Q3. What monitoring exists for signing latency, error rate, key usage, and rotation age?**

🟡 *Partly covered.* Key usage (signature counts) and rotation age or due date are visible in Keys and Notices. There is no metrics endpoint for latency or error rate; rejected signings are in the audit trail. _(App: Notices)_

**Q4. What is the incident-response runbook for key compromise, HSM failure, and trust-store failure?**

🟡 *Partly covered.* The README has runbooks for scheduled rotation and emergency revocation. Nothing is written for HSM failure (no HSM) or trust-store failure.

**Q5. Are rotation and compromise drills performed regularly?**

⬜ *Not covered.* Nothing schedules them. The Halt and emergency-override controls let you rehearse safely; put drills in your calendar. _(App: Rotation)_

**Q6. How are customers notified of key changes, revocations, and trust-store updates?**

🟡 *Partly covered.* In the app: the Notices page and sidebar badge, the change feed, and the Verifiers page. Nothing is pushed by email, chat or webhook; poll /v1/notices if you need that. _(App: Notices)_

### 8. Test coverage

**Design rule.** Every guarantee in this document is either covered by a test that runs in CI or marked as not covered.

**Q1. Known-answer tests and official ML-DSA test vectors?**

🟡 *Partly covered.* Hash known-answer tests and a byte-layout test for M′ run here. The ML-DSA primitive itself is tested upstream against NIST vectors; those are not re-run in this repository.

**Q2. Negative tests: malformed keys, wrong context, wrong parameter set, invalid signatures?**

🟡 *Partly covered.* Covered: tampered content, too-weak hash, digest sent to pure mode, oversize message, signing with a revoked key. Not covered: malformed keys and wrong parameter sets.

**Q3. Interoperability tests with independent ML-DSA verifiers?**

⬜ *Not covered.* Not done. Cross-check a few signatures with a second FIPS 204 implementation before relying on this.

**Q4. End-to-end tests for sign → publish key → verify → rotate → verify old and new?**

✅ *Covered.* Yes, against a real Postgres.

**Q5. Rotation tests: pre-publish, overlap, rollback, emergency rotation?**

✅ *Covered.* Pre-publish lead time, overlap, manual, automatic, halt and emergency override are tested. Rollback is roll-forward by design. _(App: Rotation)_

**Q6. Compromise tests: revoke, notify, stop signing, re-sign policy?**

🟡 *Partly covered.* Revoke, stop signing and the compromise-window verdicts are tested, and the notice appears. Re-signing is manual and not tested.

**Q7. Concurrency, load, failover, and HSM-unavailable tests?**

⬜ *Not covered.* None.

**Q8. Validation tests using archived old public keys and expired certificates with timestamps?**

🟡 *Partly covered.* Archived old keys: yes. Certificates and timestamps do not exist here.

**Q9. Audit-log and access-control tests?**

🟡 *Partly covered.* Audit chain integrity is tested. There is no access control to test.

### 9. Traceability: keys, signatures, key validity, signature validity

**Design rule.** Three separate answers for every signature (key allowed then, math right, accepted today), a lifecycle record written at change time, and a way to find any signature or key by what a person remembers.

**Q1. Does every signature resolve to a unique, versioned key ID, and can a verifier retrieve the correct historical public key?**

✅ *Covered.* Yes. Click any signature to see its key, its fingerprint and its public key. _(App: Signatures)_

**Q2. Are key metadata (trusted from/until, why retired, context) recorded at rotation time, not added later?**

✅ *Covered.* Yes. The lifecycle record (published at which trust version, why it stopped: rotated, retired or revoked, plus the note) is written when the change happens. The context is recorded on each signature. _(App: Signatures)_

**Q3. Can a user FIND a signature or key by topic, name or approximate date, instead of already knowing it?**

✅ *Covered.* Yes. The search box (top of every screen, with autocomplete) and the Find page match a file name, service, who signed, reason, labels, request ID, key label or fingerprint, and the first characters of a content hash. All words must match, and you can limit to a date range. Open a signature there to see its key and whether it is still valid. _(App: Find)_

**Q4. Can I tell which key was in service on a given date?**

✅ *Covered.* Yes: Find → “Which key was in service on a given day?” gives the primary key and any older key still inside its overlap window at that moment. _(App: Find)_

**Q5. Can a verifier distinguish cryptographic validity from policy acceptance when a key has expired or been revoked?**

✅ *Covered.* Yes: the trace gives three separate answers: was the key allowed to sign then, is the math right, would a verifier accept it today. _(App: Signatures)_

**Q6. Do audit-log entries remain verifiable after key rotation, using archived verification keys?**

✅ *Covered.* The audit chain uses plain SHA-256, not signing keys, so rotation cannot break it. _(App: Audit trail)_

**Q7. Is there a transparency log or equivalent append-only mechanism so users can detect unexpected key changes?**

🟡 *Partly covered.* An append-only hash-chained audit trail and an ever-increasing trust version that verifiers can check. There is no public transparency log and no third-party auditor. _(App: Audit trail)_

**Q8. For long-lived signatures, is LTV or timestamping in place so validation survives certificate expiry?**

⬜ *Not covered.* No (see timestamping above).

**Q9. If ctx is used, is it stable, documented, and part of the verification requirement?**

✅ *Covered.* The default context is published in the trust bundle and verifiers can require it; a signature made with another context is flagged in the trace. _(App: Trust bundle)_

### 10. User experience: never miss a change, never be lost

**Design rule.** Nobody should learn about a key change from a failed verification. Show the state, warn early with a next step and a deadline, preview impact before risky actions, and guide newcomers.

**Q1. Can a user see, in one place, every key that affects them, its status, and its validity window?**

✅ *Covered.* Keys lists every key with state, algorithm and signing window; Rotation shows them moving through their life. _(App: Keys)_

**Q2. Are advance warnings sent at configured intervals before expiry or rotation?**

🟡 *Partly covered.* Warnings appear at 30, 7 and 1 day before a rotation is due (schedule or KEY_MAX_AGE_DAYS) on Notices and in the sidebar badge. They are shown, not sent. _(App: Notices)_

**Q3. Is there an impact-preview step that identifies who will be affected before a destructive key action?**

✅ *Covered.* Rotate, Retire and Revoke each show what the key signed, which services used it, and which verifiers are not ready, before you confirm. _(App: Keys)_

**Q4. Do notifications include a concrete next action and a deadline, not just a status change?**

✅ *Covered.* Every notice has a "Do this" and, where one exists, a deadline. _(App: Notices)_

**Q5. Can the user refresh the new key and verify that the refresh succeeded before the old key is disabled?**

🟡 *Partly covered.* The readiness check shows which verifiers have fetched the bundle that lists the new key. It proves they fetched it, not that they applied it, and it advises rather than blocks. _(App: Verifiers)_

**Q6. Are old public keys and verification material kept available so existing signatures do not break?**

✅ *Covered.* Yes, never removed. _(App: Trust bundle)_

**Q7. Does the rotation flow avoid forced downtime and avoid re-promoting a used key?**

✅ *Covered.* Yes on both: overlap keeps signing running, and only Pending keys can be promoted. _(App: Rotation)_

**Q8. Is there a self-service path for routine rotation, with logs and least privilege?**

🟡 *Partly covered.* Self-service and audited, in the UI and CLI. Least privilege does not exist yet (no roles). _(App: Rotation)_

## 5. Design backlog

Everything the answers mark as partly or not covered, in the order it should be closed. Items marked **P0** block any real use.

### P0: before this holds real keys or protects anything of value
- **Authenticate and authorise callers.** Today the caller name is an unverified header. Put mTLS or OIDC in front, and add per-key permissions (who may sign with, rotate, revoke).
- **Move keys into an HSM or KMS** through the existing `KeyBackend` seam. Decide generation, backup, replication and destruction there.
- **Lock the supply chain.** Commit `go.sum`, pin base images by digest.
- **Approvals and separation of duties.** Dual control for rotate and revoke; separate key administrators from signing operators.
- **Trusted timestamps (RFC 3161) if signatures must outlive the service.** The audit time is the service's own clock.

### P1: needed for reliable operation
- **Push notifications** (email, chat, webhook) for notices and verifier lag; today they are shown, not sent.
- **Verifier acknowledgement.** Record that a verifier *applied* the bundle, not only that it fetched it, and let a rotation require it.
- **Idempotency** of sign requests (de-duplicate by request ID) and **rate limits, quotas and backpressure**.
- **High availability and disaster recovery**, with a documented runbook for trust-store and database failure; scheduled rotation and compromise drills.
- **Metrics** for signing latency, error rate and key usage.
- **Trust-root rotation.**

### P2: scope extensions
- Multi-tenant and multi-region rotation; per-tenant context binding.
- Hybrid or dual signatures during a migration.
- Certificates and a profile, if raw keys are not enough.
- Public transparency log with an independent auditor.
- Independent-implementation interoperability tests; malformed-key and wrong-parameter-set negative tests; deterministic-mode tests; load and failover tests.
- FIPS 140-3 validated module if a contract requires it.

## 6. How to change this document

Edit `frontend/src/questions.js` (the single source), then run:

```
node scripts/gen-questions-md.mjs   # docs/QUESTIONS.md
node scripts/gen-design-md.mjs      # design.md
```

The in-app Questions & answers page reads the same file, so the app, this document and docs/QUESTIONS.md always agree.
