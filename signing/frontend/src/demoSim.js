// A tiny, pure simulation of the signing service's key lifecycle, used by the Guided demo tab.
// It never calls the API and never touches real keys. Signatures here are SIMULATED.
// The rules mirror the real service: publish-before-use, overlap window, never-delete, compromise window.

export const VERIFIERS = ['ci-runner', 'edge-gw'];
export const INIT = { t: 0, trust: 0, keys: [], sigs: [], vers: { 'ci-runner': 0, 'edge-gw': 0 }, done: {}, refused: false };

const clone = (s) => JSON.parse(JSON.stringify(s));
const key = (s, id) => s.keys.find((k) => k.id === id);
export const clock = (t) => `Day ${1 + Math.floor((9 + t) / 24)}, ${String((9 + t) % 24).padStart(2, '0')}:00`;

const fetchFor = (name) => (s) => { s.vers[name] = s.trust; };
const sign = (id, name, keyId) => (s) => { s.t += 1; s.sigs.push({ id, name, key: keyId, t: s.t }); };

// id -> { label, run(state) mutates a clone, why(state) -> reason it cannot be used yet, or null }
export const ACTIONS = {
  createA: { label: 'Create the first key (Key A)', run: (s) => { s.trust = 1; s.keys.push({ id: 'A', label: 'Key A', state: 'active', from: s.t, until: null, publishedVersion: 1, endReason: '', endNote: '' }); s.vers = { 'ci-runner': 1, 'edge-gw': 1 }; } },
  signS1: { label: 'Sign “release-1.0.tar” with Key A', run: sign('S1', 'release-1.0.tar', 'A'), why: (s) => (key(s, 'A') ? null : 'Create Key A first.') },
  publishB: { label: 'Publish the next key (Key B) as “Pending”', run: (s) => { s.t += 1; s.trust += 1; s.keys.push({ id: 'B', label: 'Key B', state: 'pending', from: null, until: null, publishedVersion: s.trust, endReason: '', endNote: '' }); }, why: (s) => (key(s, 'A') ? null : 'Create Key A first.') },
  fetchCI: { label: 'ci-runner fetches the trust bundle', run: fetchFor('ci-runner') },
  fetchEdge: { label: 'edge-gw fetches the trust bundle', run: fetchFor('edge-gw') },
  rotate: { label: 'Rotate: make Key B the primary (24 h overlap)', run: (s) => { s.t += 1; s.trust += 1; const a = key(s, 'A'), b = key(s, 'B'); a.state = 'retiring'; a.until = s.t + 24; a.endReason = 'rotated'; a.endNote = 'scheduled rotation'; a.successorAt = s.t; b.state = 'active'; b.from = s.t; }, why: (s) => (key(s, 'B')?.state === 'pending' ? null : 'Publish Key B first.') },
  refreshCI: { label: 'ci-runner refreshes its bundle', run: fetchFor('ci-runner') },
  refreshEdge: { label: 'edge-gw refreshes its bundle', run: fetchFor('edge-gw') },
  signPinnedA: { label: 'A job that pinned Key A signs “hotfix-1.0.1.tar”', run: sign('S2', 'hotfix-1.0.1.tar', 'A'), why: (s) => (key(s, 'A')?.state === 'retiring' ? null : 'Key A must be in its overlap window.') },
  signNewB: { label: 'A normal job signs “release-1.1.tar” (no key named)', run: sign('S3', 'release-1.1.tar', 'B'), why: (s) => (key(s, 'B')?.state === 'active' ? null : 'Rotate to Key B first.') },
  advance: { label: 'Fast-forward 24 hours (the overlap ends)', run: (s) => { s.t += 24; const a = key(s, 'A'); if (a.state === 'retiring') a.state = 'retired'; }, why: (s) => (key(s, 'A')?.state === 'retiring' ? null : 'Rotate first.') },
  tryA: { label: 'Try to sign something with Key A now', run: (s) => { s.refused = true; }, why: (s) => (key(s, 'A')?.state === 'retired' ? null : 'Fast-forward past the overlap first.') },
  revokeA: { label: 'Revoke Key A: its seed may have leaked at the cutover', run: (s) => { s.t += 1; s.trust += 1; const a = key(s, 'A'); a.state = 'revoked'; a.endReason = 'revoked'; a.endNote = 'seed may have leaked'; a.compromiseSince = a.successorAt; }, why: (s) => (key(s, 'A') && key(s, 'A').state !== 'revoked' && key(s, 'B')?.state === 'active' ? null : 'Complete the rotation first.') },
  refresh2CI: { label: 'ci-runner fetches the revocation', run: fetchFor('ci-runner') },
  refresh2Edge: { label: 'edge-gw fetches the revocation', run: fetchFor('edge-gw') },
};

export function apply(state, id) {
  const a = ACTIONS[id];
  if (!a || state.done[id]) return state;
  if (a.why && a.why(state)) return state;
  const s = clone(state);
  a.run(s);
  s.done[id] = true;
  return s;
}

// ---- what verifiers need, and who is behind -------------------------------------------------
export function readiness(s) {
  const pending = s.keys.find((k) => k.state === 'pending');
  const required = pending ? pending.publishedVersion : s.trust;
  const rows = VERIFIERS.map((n) => ({ name: n, version: s.vers[n], current: s.vers[n] >= required }));
  const late = rows.filter((r) => !r.current);
  let verdict = 'none', msg = 'No next key is published yet.';
  if (pending) {
    verdict = late.length ? 'wait' : 'safe';
    msg = late.length ? `${late.map((r) => r.name).join(' and ')} ${late.length === 1 ? 'has' : 'have'} not fetched trust version ${required}, which lists Key B.` : `Both verifiers hold trust version ${required}, which lists Key B. Rotating will not surprise anyone.`;
  }
  return { pending, required, rows, late, verdict, msg };
}

// ---- trace of one signature: three separate answers --------------------------------------------
export function traceOf(s, sig) {
  const k = key(s, sig.key);
  const inWindow = sig.t >= k.from && (k.until == null || sig.t <= k.until);
  const overlap = k.successorAt != null && sig.t >= k.successorAt;
  const role = overlap ? 'during the overlap, pinned to the old key' : 'as the primary key';
  const validThen = inWindow
    ? { status: 'pass', text: `Yes. ${k.label} was allowed to sign at ${clock(sig.t)}, ${role}.` }
    : { status: 'fail', text: `No. ${k.label} was not allowed to sign at ${clock(sig.t)}.` };
  const math = { status: 'pass', text: 'Yes (simulated here; the real service re-checks the stored digest).' };
  let accepted;
  if (k.state === 'revoked') {
    accepted = k.compromiseSince != null && sig.t < k.compromiseSince
      ? { status: 'warn', text: `Yes, with a note: it was made before the compromise began (${clock(k.compromiseSince)}), so it stays trusted.` }
      : { status: 'fail', text: `No. It was made inside the compromise window (from ${clock(k.compromiseSince)}). Re-sign it with a new key.` };
  } else if (k.endReason === 'rotated') {
    accepted = { status: 'pass', text: `Yes. ${k.label} was replaced by routine rotation, which never invalidates old signatures.` };
  } else {
    accepted = { status: 'pass', text: 'Yes. The key is in service.' };
  }
  return { sig, key: k, validThen, math, accepted };
}

// ---- notices, as the real app would raise them ---------------------------------------------------
export function notices(s) {
  const out = [];
  const r = readiness(s);
  const a = key(s, 'A'), b = key(s, 'B');
  if (r.pending && r.late.length) out.push({ sev: 'warning', title: `${r.late.length} of ${r.rows.length} verifiers have not seen the next key`, todo: `Ask ${r.late.map((x) => x.name).join(' and ')} to fetch the trust bundle, or wait before rotating.` });
  if (a && a.state === 'retiring') out.push({ sev: 'info', title: `Old Key A stops signing at ${clock(a.until)}`, todo: 'Switch any job that pinned Key A to the primary key (or let it name no key).' });
  const behind = VERIFIERS.filter((n) => s.vers[n] < s.trust);
  if (!r.pending && behind.length && s.keys.length) out.push({ sev: a && a.state === 'revoked' ? 'critical' : 'warning', title: `${behind.join(' and ')} ${behind.length === 1 ? 'is' : 'are'} behind on the trust bundle`, todo: 'Make them fetch it now. Until they do they still trust what the old bundle says.' });
  if (a && a.state === 'revoked') {
    const bad = s.sigs.filter((g) => g.key === 'A' && g.t >= a.compromiseSince);
    if (bad.length) out.push({ sev: 'warning', title: `Key A was revoked: ${bad.length} signature${bad.length > 1 ? 's' : ''} need re-signing`, todo: `Re-sign ${bad.map((g) => g.name).join(', ')} with Key B.` });
  }
  if (b && b.state === 'active' && !s.keys.some((k) => k.state === 'pending') && !(a && a.state === 'revoked')) out.push({ sev: 'info', title: 'No next key is published', todo: 'Publish the next key well before the next rotation so verifiers can learn it first.' });
  return out;
}

// ---- impact previews (shown BEFORE the risky click) -----------------------------------------------
export function impactRotate(s) {
  const r = readiness(s);
  return [r.msg, 'Key B becomes primary. Jobs that name no key switch automatically.', 'Key A can keep signing for 24 hours, then it is verify-only. Everything it signed stays valid.'];
}
export function impactRevoke(s) {
  const a = key(s, 'A');
  const at = a.successorAt;
  const n = s.sigs.filter((g) => g.key === 'A' && g.t >= at).length;
  const m = s.sigs.filter((g) => g.key === 'A' && g.t < at).length;
  return [`${n} signature${n === 1 ? '' : 's'} made with Key A on or after the cutover (${clock(at)}) would be distrusted and need re-signing.`, `${m} earlier signature${m === 1 ? '' : 's'} stay trusted.`, 'Verifiers only learn about the revocation when they fetch the new bundle. Until then they still trust Key A.'];
}
