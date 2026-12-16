// ---- API -------------------------------------------------------------------------------
export const actor = {
  get: () => localStorage.getItem('actor') || 'demo.user@example.com',
  set: (v) => localStorage.setItem('actor', v),
};

export async function api(path, { method = 'GET', body } = {}) {
  const r = await fetch('/api' + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-Actor': actor.get() },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { message: text.slice(0, 300) }; }
  if (!r.ok) throw Object.assign(new Error(data.message || r.statusText), { code: data.code, status: r.status });
  return data;
}

// ---- bytes -----------------------------------------------------------------------------
export const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
export const unhex = (s) => {
  const c = s.replace(/[\s:]/g, '').toLowerCase();
  if (!/^([0-9a-f]{2})*$/.test(c) || !c) throw new Error('Not valid hex');
  return Uint8Array.from(c.match(/../g), (h) => parseInt(h, 16));
};
export const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const utf8 = (s) => new TextEncoder().encode(s);

// DER TLV for an OBJECT IDENTIFIER (exactly what HashML-DSA embeds in M')
export function derOidHex(oid) {
  const a = oid.split('.').map(Number);
  const body = [40 * a[0] + a[1]];
  for (const n of a.slice(2)) {
    const t = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) t.unshift((v & 0x7f) | 0x80);
    body.push(...t);
  }
  return hex(Uint8Array.from([0x06, body.length, ...body]));
}

// ---- formatting ------------------------------------------------------------------------
export function fmtBytes(n) {
  n = Number(n);
  if (n < 1024) return `${n} B`;
  const u = ['KiB', 'MiB', 'GiB', 'TiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 2 : 1)} ${u[i]}`;
}
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—');
export const short = (s, n = 10) => (s && s.length > n * 2 + 1 ? `${s.slice(0, n)}…${s.slice(-6)}` : s);
export function download(name, text, type = 'application/json') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---- vocabulary ------------------------------------------------------------------------
export const TARGET_TYPES = [
  { id: 'TARGET_TYPE_FILE', label: 'File', hint: 'Any file: archive, installer, document' },
  { id: 'TARGET_TYPE_IMAGE', label: 'Image', hint: 'Container / VM / disk image, or a picture' },
  { id: 'TARGET_TYPE_CERTIFICATE', label: 'Certificate', hint: 'X.509, PEM or DER' },
  { id: 'TARGET_TYPE_PUBLIC_KEY', label: 'Public key', hint: 'A key you are endorsing' },
  { id: 'TARGET_TYPE_SERVICE', label: 'Service', hint: 'A service release / identity statement' },
  { id: 'TARGET_TYPE_MANIFEST', label: 'Manifest', hint: 'SBOM, release manifest, config bundle' },
  { id: 'TARGET_TYPE_OTHER', label: 'Other', hint: 'Anything else' },
];
export const typeLabel = (id) => TARGET_TYPES.find((t) => t.id === id)?.label ?? id;
export const modeLabel = (m) => (m === 'SIGNING_MODE_PURE' ? 'Pure ML-DSA' : m === 'SIGNING_MODE_HASH_ML_DSA' ? 'HashML-DSA' : m);
export const stateLabel = (s) => ({ KEY_STATE_ACTIVE: 'Active', KEY_STATE_PENDING: 'Pending', KEY_STATE_RETIRING: 'Retiring', KEY_STATE_RETIRED: 'Retired', KEY_STATE_REVOKED: 'Revoked' }[s] ?? s);
export const SMALL_TYPES = new Set(['TARGET_TYPE_CERTIFICATE', 'TARGET_TYPE_PUBLIC_KEY', 'TARGET_TYPE_SERVICE']);
export const BYTES_IN_BODY_TYPES = new Set(['TARGET_TYPE_CERTIFICATE', 'TARGET_TYPE_PUBLIC_KEY']); // server normalises PEM->DER

// ---- the advisor: which mode + hash? ---------------------------------------------------
// Rules (see README "Choosing a mode"):
//  * Content that is small and *is* the object (cert, key, service statement, <=1 MiB): PURE.
//    Fewest moving parts, no dependence on a pre-hash, and the most widely implemented.
//  * Big content, or content that never leaves the client: HashML-DSA with the digest computed client-side.
//  * Hash: the fastest one that still gives >= lambda bits of collision strength => SHA-512.
export function advise({ type, size, source, key, config }) {
  const why = [];
  let mode = 'SIGNING_MODE_PURE', forced = false;
  const maxMsg = Number(config?.maxMessageBytes ?? 16777216);
  if (source === 'digest') {
    mode = 'SIGNING_MODE_HASH_ML_DSA'; forced = true;
    why.push('You supplied a digest, not the content, so only HashML-DSA can work: the server signs “which hash, which digest” without ever seeing the bytes.');
  } else if (size != null && size > maxMsg) {
    mode = 'SIGNING_MODE_HASH_ML_DSA'; forced = true;
    why.push(`This is ${fmtBytes(size)}; Pure mode is capped at ${fmtBytes(maxMsg)} because the whole message is uploaded. HashML-DSA lets your browser hash it locally and send only a few dozen bytes.`);
  } else if (SMALL_TYPES.has(type) || (size != null && size <= 1024 * 1024)) {
    why.push('Small object that is itself the thing being attested: Pure ML-DSA signs the bytes directly, with no pre-hash to trust and the widest verifier support.');
  } else {
    mode = 'SIGNING_MODE_HASH_ML_DSA';
    why.push('Mid-sized content: HashML-DSA keeps the upload to a digest, and your copy stays on your machine.');
  }
  let hash = 'SHA2_512';
  if (mode === 'SIGNING_MODE_HASH_ML_DSA') {
    why.push('SHA-512 is recommended: ≥256-bit collision strength (enough for every ML-DSA set) and the fastest in-browser option for multi-GB files.');
    if (key) {
      const lam = Number(config?.parameterSets?.find((p) => p.parameterSet === key.parameterSet)?.lambda ?? 0);
      if (lam) why.push(`${config.parameterSets.find((p) => p.parameterSet === key.parameterSet).name} needs a pre-hash with ≥${lam}-bit collision strength; weaker ones are disabled.`);
    }
  }
  return { mode, hash, why, forced };
}

export const hashOk = (h, key, config) => {
  if (!config?.enforceHashStrength || !key) return true;
  const lam = Number(config.parameterSets.find((p) => p.parameterSet === key.parameterSet)?.lambda ?? 0);
  return Number(h.collisionBits) >= lam;
};

export function downloadBytes(name, u8, type = 'application/octet-stream') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([u8], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---- continuity helpers ----------------------------------------------------------------
export function fmtAgo(iso, now = Date.now()) {
  if (!iso) return 'never';
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  const f = (n, u) => `${n} ${u}${n === 1 ? '' : 's'}`;
  const a = Math.abs(s);
  const t = a < 90 ? f(a, 'second') : a < 5400 ? f(Math.round(a / 60), 'minute') : a < 172800 ? f(Math.round(a / 3600), 'hour') : f(Math.round(a / 86400), 'day');
  return s >= 0 ? `${t} ago` : `in ${t}`;
}
