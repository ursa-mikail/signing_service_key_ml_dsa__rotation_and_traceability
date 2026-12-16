# Changelog

## 1.2.0 — continuity & traceability

Terminology fixed everywhere: **signing service continuity** (keep producing signatures during rotation) vs **signature validation continuity** (old signatures keep validating). "Signature service continuity" is no longer used.

**Traceability**
- `GET /v1/signatures/trace` and a *Key & validity trace* panel on **Signatures**: key lifecycle record (trusted from/until, trust version that published it, why it stopped: rotated / retired / revoked + reason), three separate verdicts (key allowed to sign then · math right · accepted today) and a timeline.
- New table `key_lifecycle` (migration 004, back-filled for existing keys from the audit log).

**Never miss a change**
- **Verifiers** page + registry (`/v1/consumers`): verifiers name themselves with `X-Consumer` / `x-consumer` / `signctl trust fetch --consumer`; status Up to date / Behind / Failing closed / Never fetched.
- **Rotation readiness** (`/v1/readiness`): safe / wait / unknown, shown on Rotation and Verifiers.
- **Impact preview** (`/v1/keys/impact`) before Rotate, Retire and Revoke, including how many signatures a compromise window would distrust.
- **Notices** page, sidebar badge and "what changed recently" feed (`/v1/notices`); 30/7/1-day rotation-due warnings driven by `KEY_MAX_AGE_DAYS` (default 90).

**Find things (traceability you can start from a question)**
- Search box with autocomplete on every screen and a **Find** page: signatures, keys and verifiers by file name, service, person, reason, labels, request id, key label/fingerprint, hash prefix, and date range (`GET /v1/search`).
- *Which key was in service on a given day?* (`GET /v1/keys/at`).

**Guided demo**
- New first tab: a standalone, in-browser, nine-step walkthrough with a safe simulation (publish → verifiers catch up → rotate → overlap → old signatures stay valid → compromise). Opens by default on first visit and works without the API.

**Questions & guidance**
- New **Questions & answers** page and `docs/QUESTIONS.md` (generated): all 79 questions from the coverage review and the traceability/UX checklists, each with an answer, status and link to the screen.
- **Start here** now opens with guided paths (sign, rotate safely, check an old signature, compromise, am I missing anything). Every screen links to the questions it answers.

**Docs & tests**
- README: terminology, traceability, never-miss UX, an honest coverage checklist (✅/🟡/⬜), new API tables, config and production-checklist items.
- New service tests: consumers & readiness, trace across rotation and revocation, impact warnings. Migration 004 upgrade path verified on a database that already had keys.

Not included: push notifications (email/webhook), gRPC twins of the new REST endpoints, trusted timestamping. See the coverage checklist.
