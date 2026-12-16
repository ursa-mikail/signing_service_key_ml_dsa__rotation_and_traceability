import { useEffect, useState } from 'react';
import { derOidHex, hex, fmtBytes, stateLabel, short } from './lib.js';

export function Copy({ text, label = 'Copy' }) {
  const [ok, setOk] = useState(false);
  return (
    <button type="button" className="btn tiny" onClick={async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1200); } catch { /* clipboard unavailable on http origins */ } }}>
      {ok ? 'Copied' : label}
    </button>
  );
}

export const Mono = ({ children, className = '' }) => <code className={`mono ${className}`}>{children}</code>;

export function Badge({ kind = 'neutral', children }) { return <span className={`badge ${kind}`}>{children}</span>; }
export const StateBadge = ({ state }) => <Badge kind={{ KEY_STATE_ACTIVE: 'ok', KEY_STATE_PENDING: 'info', KEY_STATE_RETIRING: 'warn', KEY_STATE_RETIRED: 'neutral', KEY_STATE_REVOKED: 'bad' }[state]}>{stateLabel(state)}</Badge>;

export function Notice({ kind = 'info', title, children }) {
  return (
    <div className={`notice ${kind}`} role={kind === 'bad' ? 'alert' : 'status'}>
      {title && <strong>{title}</strong>}
      <div>{children}</div>
    </div>
  );
}

export function Page({ title, lead, children, actions }) {
  return (
    <section className="page">
      <header className="page-head">
        <div><h1>{title}</h1>{lead && <p className="lead">{lead}</p>}</div>
        {actions && <div className="page-actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

export function Field({ label, hint, children, htmlFor }) {
  return (
    <label className="field" htmlFor={htmlFor}>
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function useAsync(fn, deps) {
  const [s, set] = useState({ loading: true, data: null, error: null });
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    set((x) => ({ ...x, loading: true }));
    fn().then((data) => live && set({ loading: false, data, error: null }), (error) => live && set({ loading: false, data: null, error }));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  return { ...s, reload: () => setN((x) => x + 1) };
}

/**
 * The signature element of the UI: the exact bytes the key will sign (M').
 * Pure:        00 | len(ctx) | ctx | message
 * HashML-DSA:  01 | len(ctx) | ctx | DER(OID of hash) | PH(message)
 */
export function Ribbon({ mode, ctxText, hashInfo, digestHex, messageBytes }) {
  const ctx = new TextEncoder().encode(ctxText || '');
  const seg = [];
  const hash = mode === 'SIGNING_MODE_HASH_ML_DSA';
  seg.push({ k: 'dom', name: hash ? 'domain 0x01' : 'domain 0x00', val: hash ? '01' : '00', bytes: 1, tip: hash ? 'HashML-DSA domain separator' : 'Pure ML-DSA domain separator' });
  seg.push({ k: 'len', name: 'ctx length', val: ctx.length.toString(16).padStart(2, '0'), bytes: 1, tip: 'Length of the context string' });
  if (ctx.length) seg.push({ k: 'ctx', name: 'context', val: hex(ctx), bytes: ctx.length, tip: `Context string “${ctxText}”` });
  if (hash && hashInfo) {
    seg.push({ k: 'oid', name: 'hash OID', val: derOidHex(hashInfo.oid), bytes: 11, tip: `DER OID of ${hashInfo.name}, binds the hash choice into the signature` });
    seg.push({ k: 'dig', name: `${hashInfo.name} digest`, val: digestHex || '·'.repeat(8), bytes: Number(hashInfo.digestBytes), tip: digestHex ? 'The digest of your content' : 'Computed in your browser when you press Sign', pending: !digestHex });
  } else if (!hash) {
    seg.push({ k: 'msg', name: 'your content', val: '', bytes: messageBytes ?? 0, tip: 'The entire message is part of what is signed', label: messageBytes != null ? fmtBytes(messageBytes) : 'content' });
  }
  const w = (b) => 3 + Math.sqrt(Math.max(b, 1)) * 4;
  return (
    <figure className="ribbon" aria-label="Exactly what will be signed (M prime)">
      <figcaption>What the key signs <span className="muted">(M′, byte for byte)</span></figcaption>
      <div className="ribbon-bar">
        {seg.map((s, i) => (
          <div key={i} className={`seg ${s.k} ${s.pending ? 'pending' : ''}`} style={{ flexGrow: w(s.bytes) }} title={s.tip}>
            <span className="seg-name">{s.name}</span>
            <span className="seg-val mono">{s.label ?? short(s.val, 8)}</span>
            <span className="seg-n">{s.bytes} B</span>
          </div>
        ))}
      </div>
    </figure>
  );
}

export function Progress({ done, total, mbps, onCancel, label = 'Hashing in your browser' }) {
  const pct = total ? Math.round((done / total) * 100) : 0;
  return (
    <div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
      <div className="progress-top"><span>{label}</span><span className="mono">{fmtBytes(done)} / {fmtBytes(total)} · {mbps?.toFixed(0)} MB/s</span></div>
      <div className="progress-track"><div style={{ width: `${pct}%` }} /></div>
      {onCancel && <button type="button" className="btn tiny" onClick={onCancel}>Cancel</button>}
    </div>
  );
}
