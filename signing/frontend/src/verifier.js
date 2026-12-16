// The verifier decision pipeline, written as ORDERED GATES so a person can watch it run.
// It mirrors backend/internal/trust.Bundle.Check (same rules, same results — see verifier.test.mjs).
//
// Two different clocks are involved, and mixing them up is the classic mistake:
//   signedAt    — when the signature was made          → checked against the SIGNING window
//   verifiedAt  — when someone is checking it now      → checked against verify_not_after
// signing_not_after closes the first. Only verify_not_after closes the second.

const t = (s) => (s ? new Date(s).getTime() : null);
const iso = (ms) => new Date(ms).toISOString().replace('.000Z', 'Z');

export function evaluate(bundle, { keyId, signedAt, verifiedAt, prehash = '', context = '', requireContext = true }) {
  const steps = [];
  const k = bundle.keys.find((x) => x.key_id === keyId);
  const step = (id, title, status, detail) => steps.push({ id, title, status, detail });
  const reasons = [], warnings = [];
  const fail = (m) => reasons.push(m);

  // 1 ─ is the key in the bundle at all?
  if (!k) {
    step('known', 'Is this key in the trust bundle?', 'fail', `“${keyId}” is not listed. An unknown key and a deleted key look the same — that is why keys are never deleted.`);
    fail('unknown key');
    return { steps, allowed: false, reasons, warnings, key: null };
  }
  step('known', 'Is this key in the trust bundle?', 'pass', `Yes — listed as “${k.state}”.`);

  // 2 ─ revoked? then the compromise window decides
  const cw = t(k.compromise_window_start);
  if (k.state === 'revoked') {
    if (cw == null) { step('revoked', 'Revoked: was the signature made before the compromise?', 'fail', 'Revoked with no compromise window recorded, so everything this key ever signed is distrusted.'); fail('revoked, no compromise window'); }
    else if (signedAt >= cw) { step('revoked', 'Revoked: was the signature made before the compromise?', 'fail', `Signed ${iso(signedAt)}, on/after the compromise window start ${iso(cw)}. Suspect.`); fail('inside compromise window'); }
    else { step('revoked', 'Revoked: was the signature made before the compromise?', 'pass', `Signed ${iso(signedAt)}, before the compromise window (${iso(cw)}). Still trusted.`); warnings.push('key was revoked later; this signature pre-dates the compromise'); }
  } else step('revoked', 'Revoked: was the signature made before the compromise?', 'skip', 'Key is not revoked.');

  // 3 ─ pending keys must never have signed
  if (k.state === 'pending') { step('pending', 'Is the key already allowed to sign?', 'fail', 'It is only PENDING: published early so verifiers know it, but it must not have signed anything yet.'); fail('pending key signed'); }
  else step('pending', 'Is the key already allowed to sign?', 'pass', k.state === 'revoked' ? 'Judged by the revocation gate above.' : `State “${k.state}” may have signed.`);

  // 4 ─ signing window opens
  const snb = t(k.signing_not_before);
  if (snb != null && signedAt < snb) { step('sbefore', 'Was it signed after the signing window opened?', 'fail', `Signed ${iso(signedAt)}, before signing_not_before ${iso(snb)}.`); fail('signed before the window opened'); }
  else step('sbefore', 'Was it signed after the signing window opened?', snb == null ? 'skip' : 'pass', snb == null ? 'No start boundary (signing_not_before is null).' : `${iso(signedAt)} ≥ ${iso(snb)}.`);

  // 5 ─ signing window closes   (NOT a verification cutoff!)
  const sna = t(k.signing_not_after);
  if (sna != null && signedAt > sna) { step('safter', 'Was it signed before the signing window closed?', 'fail', `Signed ${iso(signedAt)}, after signing_not_after ${iso(sna)}. The key was no longer allowed to create new signatures.`); fail('signed after the window closed'); }
  else step('safter', 'Was it signed before the signing window closed?', sna == null ? 'skip' : 'pass', sna == null ? 'Still open (signing_not_after is null).' : `${iso(signedAt)} ≤ ${iso(sna)}. (This only limits NEW signatures; it is not a verification expiry.)`);

  // 6 ─ verification window  (the only thing that stops OLD signatures verifying)
  const vna = t(k.verify_not_after);
  if (vna != null && verifiedAt > vna) { step('vafter', 'Is verification still allowed today?', 'fail', `Verifying ${iso(verifiedAt)}, after verify_not_after ${iso(vna)}. Old signatures from this key no longer verify.`); fail('verification window closed'); }
  else step('vafter', 'Is verification still allowed today?', vna == null ? 'pass' : 'pass', vna == null ? 'verify_not_after is null: old signatures verify forever.' : `${iso(verifiedAt)} ≤ ${iso(vna)}.`);

  // 7 ─ policy: pre-hash and context
  if (prehash) {
    const ok = bundle.defaults.allowed_prehash.includes(prehash);
    step('prehash', 'Is the pre-hash allowed?', ok ? 'pass' : 'fail', ok ? `${prehash} is in allowed_prehash.` : `${prehash} is not in ${bundle.defaults.allowed_prehash.join(', ')}.`);
    if (!ok) fail('pre-hash not allowed');
  } else step('prehash', 'Is the pre-hash allowed?', 'skip', 'Pure ML-DSA: no pre-hash.');
  if (requireContext && bundle.defaults.context) {
    const ok = context === bundle.defaults.context;
    step('context', 'Does the context match this environment?', ok ? 'pass' : 'fail', ok ? `“${context}”.` : `“${context}” ≠ required “${bundle.defaults.context}” (a signature from another environment?).`);
    if (!ok) fail('context mismatch');
  } else step('context', 'Does the context match this environment?', 'skip', 'Not required.');

  // 8 ─ informational
  if (k.state === 'retiring') warnings.push(`key is RETIRING; the primary is now ${bundle.primary_key_id}`);
  if (k.state === 'retired') warnings.push('key is RETIRED (verify-only)');
  step('crypto', 'Does the ML-DSA signature verify with this public key?', 'info', 'Checked by the real verifier (signctl verify). The simulator assumes the math passes so you can see the policy gates.');
  return { steps, allowed: reasons.length === 0, reasons, warnings, key: k };
}
