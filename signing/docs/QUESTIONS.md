# Questions & answers: is the ML-DSA signing service well covered?

> Generated from `frontend/src/questions.js` (run `node scripts/gen-questions-md.mjs`). The same text is in the app under **Questions & answers**.

**79 questions: 34 covered, 30 partly covered, 15 not covered.** The "not covered" rows are what you must close elsewhere before production.

## The five big questions

### What are the questions to ask so the ML-DSA signing service is well covered?

Everything on this page: eight areas (scope, key lifecycle, rotation design, signing behaviour, validation continuity, security, operations, tests) plus traceability and user experience. Each question has a status for this service, so you can see what is covered, what is partly covered and what is your job to close.

### How does key rotation work?

1. **Publish.** Create the next key. It is Pending: listed in the trust bundle, not yet able to sign.
2. **Wait until verifiers have it.** The readiness check names any verifier that has not fetched the bundle that lists the new key.
3. **Rotate.** Promote it. It becomes primary; callers that name no key switch automatically. Review the impact preview first.
4. **Overlap.** The old key (Retiring) can still sign for the overlap you chose, then becomes verify-only forever.
5. **Check.** Notices shows anything still needing action; the old key’s signatures keep validating.

*Emergency (suspected compromise): publish a new key, revoke the old one with the time the compromise began, promote the new key, then re-sign anything inside the compromise window. Keys → Revoke shows how many that is.*

### Is it "signature service continuity" or "signature validation continuity"?

Neither phrase is right on its own; they are two different things. Signing service continuity is the ability to keep producing signatures during rotation, failover or maintenance. Signature validation continuity is the ability to keep validating signatures made under old keys. "Old signatures still validate after rotation" is signature validation continuity. "Signature service continuity" is ambiguous, so this app does not use it. An old signature does not need the old private key, only the old trusted public key and enough status information.

### How do I trace a key to its signatures, and tell key validity from signature validity?

Open Signatures and click any row. You get the key that signed it and its full lifecycle (when it was published, trusted from/until, why it stopped), then three separate answers: was the key allowed to sign at that moment, is the signature mathematically right, and would a verifier accept it today. They can differ: a key retired on schedule leaves old signatures fully valid, a revoked key distrusts only the compromise window. The audit trail ties every signature to who asked and when.

### How do users never miss a thing or get lost?

1. **Start here.** Pick what you want to do; each path lists its steps in order.
2. **Notices.** What needs attention now, what to do and by when. The sidebar badge counts warnings.
3. **Verifiers.** Who relies on the bundle and whether each has caught up.
4. **Impact preview.** Before any rotate, retire or revoke, you see who and what it affects.
5. **Trace.** For any signature, which key and whether it is valid, with the reason.

*Honest limits: notices are shown, not pushed (no email or webhook); verifier check-ins prove a bundle was fetched, not applied; and nothing stops a determined operator from ignoring the advice. Nobody should learn about a key change from a failed verification, but only if verifiers check in and someone looks at Notices.*

## All questions

### 1. Scope and algorithm choices

| Question | Status | Answer |
|---|---|---|
| Which ML-DSA parameter sets are supported: ML-DSA-44, -65, -87? | ✅ Covered | All three. You choose one per key when you create it; ML-DSA-65 is the recommended default. |
| Is the service signing pure ML-DSA or pre-hash ML-DSA? If pre-hash, which hash and encoding? | ✅ Covered | Both. Pure ML-DSA signs the whole message (small objects). HashML-DSA signs the hash: SHA-2, SHA-3 or SHAKE variants. The hash OID (DER-encoded) and the digest are inside the signed bytes M′, so the hash choice cannot be swapped later. A strength policy refuses hashes weaker than the key (ENFORCE_HASH_STRENGTH). |
| Is the ctx context string used? How is it bound to the application/tenant/use case? | 🟡 Partly covered | Used and recorded on every signature (up to 255 bytes, inside the signed bytes). The default is mldsa-signer/<environment>/v1 and it is published in the trust bundle so verifiers can require it. Binding a context to a tenant or application is by convention: the caller chooses it, the service does not map callers to contexts. |
| Is signing deterministic or hedged? What is the policy and test coverage for both? | 🟡 Partly covered | Hedged (fresh randomness) by default, which is the FIPS 204 default. DETERMINISTIC_SIGNING=true switches to deterministic. The automated tests exercise hedged mode; deterministic mode is not separately tested. |
| Are keys represented as raw ML-DSA keys, certificates, or both? What certificate/profile format? | 🟡 Partly covered | Raw keys only (public key as PEM, with a SHA-256 fingerprint). You can sign a certificate’s bytes as an attestation, but the service is not a CA: it issues no X.509 certificates and defines no certificate profile. |
| Are hybrid signatures or dual signatures required during migration? | ⬜ Not covered | Not supported. During rotation old and new keys overlap, but each signature has one key. If you need classical + ML-DSA together, run both signers and store both signatures. |
| What compliance regime applies: FIPS 204, FIPS 140-3/HSM, internal policy, contracts? | 🟡 Partly covered | The algorithm follows FIPS 204 (Cloudflare circl, tested upstream against NIST vectors). The service is NOT a FIPS 140-3 validated module and keys are not in an HSM, so it cannot satisfy a requirement for validated cryptography as shipped. |

### 2. Key lifecycle and key management

| Question | Status | Answer |
|---|---|---|
| How are ML-DSA keys generated? Inside an HSM? From a seed? Entropy source and audit? | 🟡 Partly covered | From a 32-byte seed read from the operating system’s secure random generator inside the service. The seed is stored wrapped (AES-256-GCM, bound to the key ID). Every creation is an audit event. HSM generation is a prepared seam (KeyBackend) but not implemented. |
| How are private keys backed up, restored, replicated, and zeroized? | 🟡 Partly covered | Backed up with the Postgres database (wrapped seeds). Whoever holds MASTER_KEY_HEX can unwrap them, so back that key up separately: lose it and the keys are unusable. There is no replication logic and no zeroization or destroy operation. |
| Who can approve key creation, activation, rotation, revocation, and destruction? | ⬜ Not covered | Anyone who can reach the API can do all of them. The actor is recorded in the audit trail but the name is NOT authenticated (demo X-Actor header). There is no approval workflow or dual control. Put real authentication in front and add approvals before production. |
| How are key IDs, versions, owners, purposes, and validity periods represented? | 🟡 Partly covered | Readable key ID, label, creator, algorithm, SHA-256 fingerprint, state and a signing window (from / until). "Purpose" is only the label, and there is no tenant or owner model beyond the creator. |
| What is the routine rotation schedule, and what triggers emergency rotation? | ✅ Covered | Rotate by hand, on an automatic interval, or halt rotation. KEY_MAX_AGE_DAYS (default 90) drives warnings 30, 7 and 1 day before a rotation is due. Emergency: revoke with a compromise start time and promote a pending key, using the audited override of the publish lead time. |
| What happens on suspected key compromise versus routine rotation? | ✅ Covered | Routine: the old key becomes Retiring, then verify-only; every signature it made stays valid. Compromise: you revoke it with a reason and a compromise start time. Signatures from before that time stay trusted, signatures from after it are distrusted. The signature trace shows which case applied. |
| How long must old public keys and certificates be retained? | ✅ Covered | The service never deletes keys, trust bundles or audit events, so the technical answer is forever. The legal or audit retention period is yours to set; make sure backups last at least that long. |
| How are old private keys protected after they stop signing, and when are they destroyed? | 🟡 Partly covered | A retired or revoked key can never sign again (enforced by the service) but its wrapped seed stays in the database exactly like the others. There is no destruction step. Decide your destruction policy and implement it in your key backend or HSM. |

### 3. Key rotation design

| Question | Status | Answer |
|---|---|---|
| Is the new public key published and trusted before the new private key starts signing? | ✅ Covered | Yes: a new key is created Pending and appears in the signed trust bundle before it can sign. MIN_PUBLISH_LEAD_SECONDS can require it to have been published for a minimum time. |
| Is there an overlap period with both old and new keys active? | ✅ Covered | Yes. At cutover the old key becomes Retiring and may keep signing for the overlap you choose (default 24 h in the UI), so in-flight jobs finish. |
| Which requests are signed with the old key versus the new key? | ✅ Covered | A Sign call with no key ID uses whichever key is primary at that moment. A caller that pins the old key ID keeps getting it during the overlap, with a warning, and is refused afterwards. |
| Is dual signing needed during transition? Who validates both signatures? | ⬜ Not covered | Not needed here and not offered: the overlap window plus publish-before-use means verifiers already trust the new key at cutover. |
| How are verifiers told about the new key? | ✅ Covered | Through a signed trust bundle (signing-<env>.json + signature) that verifiers fetch. Verifiers that name themselves are tracked, so you can see who has the version that lists the new key. |
| How are old public keys and certificates kept available for validation? | ✅ Covered | Old keys stay in the bundle forever as Retired (verify-only). A verifier using --previous rejects any bundle that deletes a key or un-revokes one. |
| What is the rollback plan if the new key is misconfigured or compromised? | ✅ Covered | Roll forward, never back: publish another new key and promote it. A key can only be promoted from Pending, so a used key is never re-promoted. A compromised new key is revoked like any other. |
| How does rotation work across multiple tenants, regions, HSMs, and failover replicas? | ⬜ Not covered | It does not. This is one service instance with one primary key and one trust root. Multi-tenant, multi-region or replicated rotation needs a design of its own. |
| How do you avoid a "rotation gap" where signatures are issued under a key verifiers do not yet trust? | ✅ Covered | Three layers: publish-before-use (Pending), the minimum publish lead time, and the readiness check that lists which verifiers have not yet fetched the bundle that contains the new key. The readiness check is advice, only the lead time is enforced. Verifiers also refuse signatures from a key that was still Pending. |

### 4. Signing service behavior

| Question | Status | Answer |
|---|---|---|
| How does the service select the signing key: by tenant, purpose, key ID, policy, or version? | 🟡 Partly covered | By key ID, or the current primary when none is given (recommended). There is no routing by tenant, purpose or policy. |
| Is the signing request authenticated and authorized? Can a caller request a specific key version? | ⬜ Not covered | No authentication or authorization: the caller name is an unverified header. Any caller can pin any key that is still allowed to sign. Add mTLS or OIDC and per-key permissions before production. |
| Is the request bound to a context, tenant, payload type, and timestamp to prevent replay/misuse? | 🟡 Partly covered | Only the context and the content (or its digest) are inside the signed bytes. Target name, type, service, caller and time are recorded in the audit trail but are NOT signed. Anything that must not be replayed elsewhere belongs in the context or the content. |
| Is signing idempotent? How are duplicate requests handled? | 🟡 Partly covered | A request ID is recorded, but duplicates are not detected: sending the same request twice produces two signatures. |
| How are concurrency, rate limits, quotas, and backpressure handled? | ⬜ Not covered | Only a maximum message size. There are no rate limits, quotas or backpressure; add them in front of the service. |
| What happens when the HSM/key is unavailable? Is there a fallback key, and is that safe? | ✅ Covered | Signing fails with a clear error. There is deliberately no fallback: the service never signs with a retired, revoked or pending key, and with no primary it tells you to create or promote one. |
| Are signing operations audited with key ID, request ID, caller, context, and result? | ✅ Covered | Yes, including rejected attempts (SIGN_REJECTED). Events are chained with SHA-256 so edits or deletions are detectable. |
| How are errors returned without leaking key material or side-channel information? | 🟡 Partly covered | Internal failures return a generic message and log the detail server-side; seeds never appear in responses. Resistance to timing and other side channels is whatever the underlying library provides and has not been assessed here. |

### 5. Signature validation continuity

| Question | Status | Answer |
|---|---|---|
| Can verifiers discover and trust the correct public key for every historical signature? | ✅ Covered | Every signature record names its key; the verification bundle for a signature contains that key, and the trust bundle lists all keys ever used. Verifiers pin the trust root fingerprint. |
| Are old public keys retained at least as long as signatures may need validation? | ✅ Covered | Never deleted, see "How long must old public keys be retained". |
| How are revocation status, CRL/OCSP, certificate expiry, and trust-anchor updates handled? | 🟡 Partly covered | There are no certificates, so no CRL/OCSP. Revocation lives in the signed trust bundle, which has an expiry (TRUST_TTL_HOURS) and an ever-increasing version to stop rollback. The trust root key itself cannot be rotated yet. |
| Is timestamping or long-term validation required for signatures that outlive the certificate/key? | ⬜ Not covered | Not provided. The signing time is the service’s own clock (audit trail), not a trusted timestamp. If signatures must outlive the service, add RFC 3161 timestamps. |
| What happens to old signatures if a key is revoked for compromise versus retired normally? | ✅ Covered | Retired normally: all stay valid. Revoked: only signatures made inside the compromise window are distrusted; with no window given, all of that key’s signatures are. |
| Are verifiers tested against signatures produced by every previous key version? | ✅ Covered | The service tests sign under a key, rotate, and verify the old signature again, including after revocation. Your own verifiers need the same test: keep a signature from every key and check it on each release. |
| How are trust-store updates distributed, and how do you prevent verifiers deleting old keys too early? | ✅ Covered | Through the signed bundle. signctl trust verify --previous rejects a new bundle that drops a key or un-revokes one, and --min-version rejects an older bundle. |
| If a key is compromised, what is the policy for signatures made under it? Re-sign? Timestamp? Notify? Invalidate? | 🟡 Partly covered | Invalidate: signatures inside the window are distrusted. The Revoke screen shows how many, a Notice tells you to re-sign them, and the Signatures page can filter by key. Re-signing and notifying the people who hold those signatures are manual. |

### 6. Security and implementation coverage

| Question | Status | Answer |
|---|---|---|
| Are ML-DSA private keys protected in an HSM or equivalent boundary? | ⬜ Not covered | No. Wrapped seeds live in Postgres. This is a demo setting; use an HSM or KMS via the KeyBackend seam. |
| Are side-channel, fault-injection, and randomness requirements addressed? | 🟡 Partly covered | Randomness: hedged signing uses fresh random bytes. Side-channel and fault-injection resistance are inherited from the library and were not evaluated. |
| Are seed handling, key import/export, and zeroization covered? | 🟡 Partly covered | Seeds are wrapped and bound to their key ID. There is no import or export API (good) and no zeroization step. |
| Is the implementation FIPS-validated or using a validated module where required? | ⬜ Not covered | No. |
| Are dependencies, firmware, and HSM supply chain controlled? | 🟡 Partly covered | The crypto library is vendored with a documented small patch. But no go.sum is committed (the Docker build runs go mod tidy) and base images are not pinned by digest, so dependency hashes are not locked. Fix: run go mod tidy, commit go.sum, pin images. There is no HSM or firmware here. |
| Are logs and audit records protected and retained? | ✅ Covered | Database triggers refuse update, delete and truncate on the audit and signature tables, and every event is hash-chained (Verify hash chain). A database superuser could still bypass triggers, so anchor the latest chain hash outside the database. |
| Is there separation of duties between key administrators and signing-service operators? | ⬜ Not covered | No roles exist. Everyone with API access can administer keys and sign. |

### 7. Availability and operations

| Question | Status | Answer |
|---|---|---|
| What is the HA/DR design for the signing service and HSM? | ⬜ Not covered | None: one service instance and one database. |
| Can the service sign during a regional failure, HSM failover, or key rotation? | 🟡 Partly covered | During rotation: yes, that is the point of publish-before-use and the overlap. During a failure of the host or database: no. |
| What monitoring exists for signing latency, error rate, key usage, and rotation age? | 🟡 Partly covered | Key usage (signature counts) and rotation age or due date are visible in Keys and Notices. There is no metrics endpoint for latency or error rate; rejected signings are in the audit trail. |
| What is the incident-response runbook for key compromise, HSM failure, and trust-store failure? | 🟡 Partly covered | The README has runbooks for scheduled rotation and emergency revocation. Nothing is written for HSM failure (no HSM) or trust-store failure. |
| Are rotation and compromise drills performed regularly? | ⬜ Not covered | Nothing schedules them. The Halt and emergency-override controls let you rehearse safely; put drills in your calendar. |
| How are customers notified of key changes, revocations, and trust-store updates? | 🟡 Partly covered | In the app: the Notices page and sidebar badge, the change feed, and the Verifiers page. Nothing is pushed by email, chat or webhook; poll /v1/notices if you need that. |

### 8. Test coverage

| Question | Status | Answer |
|---|---|---|
| Known-answer tests and official ML-DSA test vectors? | 🟡 Partly covered | Hash known-answer tests and a byte-layout test for M′ run here. The ML-DSA primitive itself is tested upstream against NIST vectors; those are not re-run in this repository. |
| Negative tests: malformed keys, wrong context, wrong parameter set, invalid signatures? | 🟡 Partly covered | Covered: tampered content, too-weak hash, digest sent to pure mode, oversize message, signing with a revoked key. Not covered: malformed keys and wrong parameter sets. |
| Interoperability tests with independent ML-DSA verifiers? | ⬜ Not covered | Not done. Cross-check a few signatures with a second FIPS 204 implementation before relying on this. |
| End-to-end tests for sign → publish key → verify → rotate → verify old and new? | ✅ Covered | Yes, against a real Postgres. |
| Rotation tests: pre-publish, overlap, rollback, emergency rotation? | ✅ Covered | Pre-publish lead time, overlap, manual, automatic, halt and emergency override are tested. Rollback is roll-forward by design. |
| Compromise tests: revoke, notify, stop signing, re-sign policy? | 🟡 Partly covered | Revoke, stop signing and the compromise-window verdicts are tested, and the notice appears. Re-signing is manual and not tested. |
| Concurrency, load, failover, and HSM-unavailable tests? | ⬜ Not covered | None. |
| Validation tests using archived old public keys and expired certificates with timestamps? | 🟡 Partly covered | Archived old keys: yes. Certificates and timestamps do not exist here. |
| Audit-log and access-control tests? | 🟡 Partly covered | Audit chain integrity is tested. There is no access control to test. |

### 9. Traceability: keys, signatures, key validity, signature validity

| Question | Status | Answer |
|---|---|---|
| Does every signature resolve to a unique, versioned key ID, and can a verifier retrieve the correct historical public key? | ✅ Covered | Yes. Click any signature to see its key, its fingerprint and its public key. |
| Are key metadata (trusted from/until, why retired, context) recorded at rotation time, not added later? | ✅ Covered | Yes. The lifecycle record (published at which trust version, why it stopped: rotated, retired or revoked, plus the note) is written when the change happens. The context is recorded on each signature. |
| Can a user FIND a signature or key by topic, name or approximate date, instead of already knowing it? | ✅ Covered | Yes. The search box (top of every screen, with autocomplete) and the Find page match a file name, service, who signed, reason, labels, request ID, key label or fingerprint, and the first characters of a content hash. All words must match, and you can limit to a date range. Open a signature there to see its key and whether it is still valid. |
| Can I tell which key was in service on a given date? | ✅ Covered | Yes: Find → “Which key was in service on a given day?” gives the primary key and any older key still inside its overlap window at that moment. |
| Can a verifier distinguish cryptographic validity from policy acceptance when a key has expired or been revoked? | ✅ Covered | Yes: the trace gives three separate answers: was the key allowed to sign then, is the math right, would a verifier accept it today. |
| Do audit-log entries remain verifiable after key rotation, using archived verification keys? | ✅ Covered | The audit chain uses plain SHA-256, not signing keys, so rotation cannot break it. |
| Is there a transparency log or equivalent append-only mechanism so users can detect unexpected key changes? | 🟡 Partly covered | An append-only hash-chained audit trail and an ever-increasing trust version that verifiers can check. There is no public transparency log and no third-party auditor. |
| For long-lived signatures, is LTV or timestamping in place so validation survives certificate expiry? | ⬜ Not covered | No (see timestamping above). |
| If ctx is used, is it stable, documented, and part of the verification requirement? | ✅ Covered | The default context is published in the trust bundle and verifiers can require it; a signature made with another context is flagged in the trace. |

### 10. User experience: never miss a change, never be lost

| Question | Status | Answer |
|---|---|---|
| Can a user see, in one place, every key that affects them, its status, and its validity window? | ✅ Covered | Keys lists every key with state, algorithm and signing window; Rotation shows them moving through their life. |
| Are advance warnings sent at configured intervals before expiry or rotation? | 🟡 Partly covered | Warnings appear at 30, 7 and 1 day before a rotation is due (schedule or KEY_MAX_AGE_DAYS) on Notices and in the sidebar badge. They are shown, not sent. |
| Is there an impact-preview step that identifies who will be affected before a destructive key action? | ✅ Covered | Rotate, Retire and Revoke each show what the key signed, which services used it, and which verifiers are not ready, before you confirm. |
| Do notifications include a concrete next action and a deadline, not just a status change? | ✅ Covered | Every notice has a "Do this" and, where one exists, a deadline. |
| Can the user refresh the new key and verify that the refresh succeeded before the old key is disabled? | 🟡 Partly covered | The readiness check shows which verifiers have fetched the bundle that lists the new key. It proves they fetched it, not that they applied it, and it advises rather than blocks. |
| Are old public keys and verification material kept available so existing signatures do not break? | ✅ Covered | Yes, never removed. |
| Does the rotation flow avoid forced downtime and avoid re-promoting a used key? | ✅ Covered | Yes on both: overlap keeps signing running, and only Pending keys can be promoted. |
| Is there a self-service path for routine rotation, with logs and least privilege? | 🟡 Partly covered | Self-service and audited, in the UI and CLI. Least privilege does not exist yet (no roles). |

