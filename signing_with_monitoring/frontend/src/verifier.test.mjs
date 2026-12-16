// Parity test: the same scenarios as backend/internal/trust/trust_test.go. Run: node src/verifier.test.mjs
import { evaluate } from './verifier.js';
const H = 3600e3, now = Date.now(), at = (ms) => new Date(ms).toISOString();
const b = {
  primary_key_id: 'k2', defaults: { context: 'ctx/np', allowed_prehash: ['SHA2_512', 'SHA3_512'] },
  keys: [
    { key_id: 'k1', state: 'retired', signing_not_before: at(now - 90 * 24 * H), signing_not_after: at(now - 48 * H) },
    { key_id: 'k2', state: 'active', signing_not_before: at(now - 48 * H) },
    { key_id: 'k3', state: 'pending' },
    { key_id: 'kx', state: 'revoked', signing_not_before: at(now - 90 * 24 * H), compromise_window_start: at(now - 72 * H) },
  ],
};
const ev = (keyId, signedAt, prehash, context) => evaluate(b, { keyId, signedAt, verifiedAt: now, prehash, context, requireContext: true }).allowed;
const cases = [
  ['old key, signed in its window', ev('k1', now - 60 * 24 * H, 'SHA2_512', 'ctx/np'), true],
  ['old key, signed after its window', ev('k1', now, 'SHA2_512', 'ctx/np'), false],
  ['primary now', ev('k2', now, 'SHA3_512', 'ctx/np'), true],
  ['pending key', ev('k3', now, 'SHA2_512', 'ctx/np'), false],
  ['unknown key', ev('zz', now, 'SHA2_512', 'ctx/np'), false],
  ['weak prehash', ev('k2', now, 'SHA2_256', 'ctx/np'), false],
  ['wrong context', ev('k2', now, 'SHA2_512', 'ctx/prod'), false],
  ['revoked, before compromise window', ev('kx', now - 80 * 24 * H, 'SHA2_512', 'ctx/np'), true],
  ['revoked, inside compromise window', ev('kx', now - 24 * H, 'SHA2_512', 'ctx/np'), false],
];
let bad = 0;
for (const [n, got, want] of cases) if (got !== want) { bad++; console.error('MISMATCH', n, got, want); }
// verify_not_after is a VERIFICATION-time cutoff, independent of signing_not_after
const b2 = { ...b, keys: [{ key_id: 'k1', state: 'retired', signing_not_after: at(now - 48 * H), verify_not_after: null }] };
if (!evaluate(b2, { keyId: 'k1', signedAt: now - 72 * H, verifiedAt: now, context: 'ctx/np' }).allowed) { bad++; console.error('signing_not_after must not close verification'); }
b2.keys[0].verify_not_after = at(now - H);
if (evaluate(b2, { keyId: 'k1', signedAt: now - 72 * H, verifiedAt: now, context: 'ctx/np' }).allowed) { bad++; console.error('verify_not_after must close verification'); }
console.log(bad ? `${bad} FAILED` : `all ${cases.length + 2} verifier cases match the Go implementation`);
process.exit(bad ? 1 : 0);
