import { useEffect, useMemo, useState } from 'react';
import { evaluate } from '../verifier.js';
import { Notice, Mono } from '../components.jsx';

const COL = { pending: '#4f93b5', active: '#1d7a4b', retiring: '#d19a2a', retired: '#8b9b96', revoked: '#a3343a' };
const ms = (s) => (s ? new Date(s).getTime() : null);
const local = (t) => { const d = new Date(t); const p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
const fromLocal = (s) => new Date(s).getTime();
const fmt = (t) => new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const tail = (id) => (id.length > 26 ? '…' + id.slice(-24) : id);

// ───────────────────────────── the state machine, drawn from the live bundle ─────────────────────────────
export function StateMachine({ doc }) {
  const by = (st) => doc.keys.filter((k) => k.state === st);
  const box = (st, x, y, title, sub) => {
    const ks = by(st);
    return (
      <g key={st}>
        <rect x={x} y={y} width="170" height="92" rx="10" fill="#fff" stroke={COL[st]} strokeWidth="2.5" />
        <rect x={x} y={y} width="170" height="22" rx="10" fill={COL[st]} /><rect x={x} y={y + 12} width="170" height="10" fill={COL[st]} />
        <text x={x + 85} y={y + 16} textAnchor="middle" className="smT">{title}</text>
        <text x={x + 85} y={y + 44} textAnchor="middle" className="smN">{ks.length}</text>
        <text x={x + 85} y={y + 62} textAnchor="middle" className="smS">{sub[0]}</text>
        <text x={x + 85} y={y + 77} textAnchor="middle" className="smS">{sub[1]}</text>
        <title>{ks.map((k) => k.key_id).join('\n') || 'none right now'}</title>
      </g>
    );
  };
  const arrow = (d, label, lx, ly, dashed, color = '#14202a') => (
    <g>
      <path d={d} fill="none" stroke={color} strokeWidth="2" strokeDasharray={dashed ? '6 4' : undefined} markerEnd="url(#smA)" />
      <text x={lx} y={ly} textAnchor="middle" className="smL" fill={color}>{label.map((l, i) => <tspan key={i} x={lx} dy={i ? 13 : 0}>{l}</tspan>)}</text>
    </g>
  );
  return (
    <svg viewBox="0 0 1000 470" className="sm" role="img" aria-label="Key state machine: pending, active, retiring, retired, and revoked, with the events that move a key between states.">
      <defs><marker id="smA" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L8 4L0 8z" fill="context-stroke" /></marker></defs>
      {box('pending', 40, 50, 'PENDING', ['published, not signing', 'verifiers can pre-load'])}
      {box('active', 280, 50, '★ ACTIVE (primary)', ['signs new signatures', 'and verifies'])}
      {box('retiring', 520, 50, 'RETIRING', ['still signs during overlap', 'always verifies'])}
      {box('retired', 770, 50, 'RETIRED', ['verify-only', 'valid forever'])}
      {box('revoked', 405, 290, 'REVOKED', ['tombstone, never deleted', 'distrusted from the window'])}
      <circle cx="16" cy="96" r="6" fill="#14202a" /><text x="16" y="124" textAnchor="middle" className="smL">create</text>
      {arrow('M24 96 L38 96', [], 0, 0)}
      {arrow('M212 96 L278 96', ['ROTATE'], 245, 84)}
      <text x="245" y="116" textAnchor="middle" className="smL2">operator</text><text x="245" y="127" textAnchor="middle" className="smL2">or timer</text>
      {arrow('M452 96 L518 96', ['newer key'], 485, 84)}
      <text x="485" y="116" textAnchor="middle" className="smL2">is promoted</text>
      {arrow('M692 96 L768 96', ['overlap ends'], 730, 84, true, '#566870')}
      <text x="730" y="116" textAnchor="middle" className="smL2">(clock)</text>
      {arrow('M365 152 C 365 205, 855 205, 855 154', ['manual retire'], 610, 218, true, '#566870')}
      {arrow('M125 152 L 420 288', ['revoke'], 235, 245, false, '#a3343a')}
      {arrow('M365 152 L 450 288', [], 0, 0, false, '#a3343a')}
      {arrow('M605 152 L 530 288', [], 0, 0, false, '#a3343a')}
      {arrow('M855 152 L 575 288', ['revoke from any state'], 770, 245, false, '#a3343a')}
      <text x="26" y="410" className="smL" fill="#14202a">Solid arrows: an operator/timer ACTION. It bumps <tspan fontWeight="700">trust_version</tspan>.</text>
      <text x="26" y="430" className="smL" fill="#566870">Dashed arrows: the clock. The state label flips, but the signing window in the bundle already said so — verifiers rely on windows.</text>
      <text x="26" y="450" className="smL" fill="#a3343a">Revoked has no exit. Its entry stays so “revoked” never looks like “unknown”.</text>
    </svg>
  );
}

export function StateTable() {
  const rows = [
    ['Pending', 'pending', '✘', '—', 'Published early so every verifier already has the key.'],
    ['★ Active', 'active', '✔', '✔', 'The primary. New signatures use it.'],
    ['Retiring', 'retiring', '✔ until signing_not_after', '✔', 'Overlap window so in-flight work finishes.'],
    ['Retired', 'retired', '✘', '✔ forever', 'Old artifacts stay valid. Never delete.'],
    ['Revoked', 'revoked', '✘', 'only before compromise_window_start', 'Tombstone with a reason and a window.'],
  ];
  return (
    <div className="table-wrap"><table className="mini">
      <thead><tr><th>State</th><th>May sign new?</th><th>Old signatures verify?</th><th>Why it exists</th></tr></thead>
      <tbody>{rows.map(([n, k, s, v, w]) => <tr key={k}><td><i className="dot" style={{ background: COL[k] }} /> <b>{n}</b></td><td>{s}</td><td>{v}</td><td>{w}</td></tr>)}</tbody>
    </table></div>
  );
}

// ───────────────────────────── per-key mini timeline with the two clocks ─────────────────────────────
function MiniTimeline({ k, signedAt, verifiedAt, now }) {
  const pts = [signedAt, verifiedAt, now, ms(k.signing_not_before), ms(k.signing_not_after), ms(k.compromise_window_start), ms(k.revoked_at), ms(k.verify_not_after)].filter((x) => x != null);
  let lo = Math.min(...pts), hi = Math.max(...pts);
  const pad = Math.max((hi - lo) * 0.15, 60e3); lo -= pad; hi += pad;
  const X0 = 20, X1 = 980, x = (t) => X0 + ((Math.min(Math.max(t, lo), hi) - lo) / (hi - lo)) * (X1 - X0);
  const snb = ms(k.signing_not_before), sna = ms(k.signing_not_after), cw = ms(k.compromise_window_start), vna = ms(k.verify_not_after);
  const rev = ms(k.revoked_at);
  const bar = (a, b, y, h, fill, label, ttl) => (b > a ? <g><rect x={x(a)} y={y} width={Math.max(x(b) - x(a), 1)} height={h} rx="4" fill={fill}><title>{ttl}</title></rect>{x(b) - x(a) > 90 && <text x={x(a) + 8} y={y + h / 2 + 4} className="mtT">{label}</text>}</g> : null);
  return (
    <svg viewBox="0 0 1000 150" className="mt" role="img" aria-label="Where the signature and the verification fall relative to this key's windows">
      <defs><pattern id="mtH" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill="#a3343a" opacity=".3" /><rect width="3" height="8" fill="#a3343a" /></pattern></defs>
      <text x={X0} y="14" className="mtL">SIGNING window — when new signatures may be created</text>
      {snb != null || k.state !== 'pending' ? bar(snb ?? lo, sna ?? hi, 22, 22, COL.active, sna == null ? 'open-ended ➜' : 'signing allowed', `signing_not_before ${snb ? fmt(snb) : '—'} → signing_not_after ${sna ? fmt(sna) : 'open'}`) : <text x={X0} y="38" className="mtL">none: pending keys never sign</text>}
      <text x={X0} y="66" className="mtL">VERIFICATION window — when signatures from this key are accepted</text>
      {k.state === 'revoked' ? <>
        {bar(lo, cw ?? lo, 74, 22, '#8b9b96', 'accepted (before compromise)', 'trusted')}
        {bar(cw ?? lo, hi, 74, 22, 'url(#mtH)', 'compromise → rejected', `compromise ${cw ? fmt(cw) : 'unknown'} / revoked ${rev ? fmt(rev) : '—'}`)}
      </> : k.state === 'pending' ? <text x={X0} y="90" className="mtL">nothing to verify yet</text> : bar(lo, vna ?? hi, 74, 22, '#8b9b96', vna == null ? 'accepted forever (verify_not_after = null) ➜' : 'accepted', `verify_not_after ${vna ? fmt(vna) : 'null (forever)'}`)}
      {[[signedAt, 'signed', '#14202a', 'diamond'], [verifiedAt, 'verifying', '#1d6f8a', 'tri']].map(([t, l, c, s], i) => (
        <g key={l}><line x1={x(t)} x2={x(t)} y1="18" y2="112" stroke={c} strokeWidth="2" strokeDasharray={i ? '4 3' : undefined} />
          <path d={s === 'diamond' ? `M${x(t)} 112 l7 8 l-7 8 l-7 -8z` : `M${x(t) - 7} 114 h14 l-7 14z`} fill={c} />
          <text x={x(t)} y="146" textAnchor="middle" className="mtM" fill={c}>{l} {fmt(t)}</text></g>
      ))}
    </svg>
  );
}

// ───────────────────────────── the simulator ─────────────────────────────
const ICON = { pass: ['✔', 'ok'], fail: ['✘', 'bad'], skip: ['–', 'skip'], info: ['ℹ', 'info'] };
const PREHASH = ['', 'SHA2_256', 'SHA2_384', 'SHA2_512', 'SHA2_512_256', 'SHA3_256', 'SHA3_384', 'SHA3_512', 'SHAKE128', 'SHAKE256'];

export function Simulator({ doc }) {
  const now = Date.now();
  const [keyId, setKeyId] = useState(doc.primary_key_id || doc.keys[doc.keys.length - 1]?.key_id);
  const [signedAt, setSignedAt] = useState(now);
  const [verifiedAt, setVerifiedAt] = useState(now);
  const [prehash, setPrehash] = useState('SHA2_512');
  const [context, setContext] = useState(doc.defaults.context);
  useEffect(() => { setContext(doc.defaults.context); }, [doc.defaults.context]);
  const k = doc.keys.find((x) => x.key_id === keyId) ?? doc.keys[0];
  const res = useMemo(() => evaluate(doc, { keyId: k.key_id, signedAt, verifiedAt, prehash, context, requireContext: true }), [doc, k, signedAt, verifiedAt, prehash, context]);
  const snb = ms(k.signing_not_before), sna = ms(k.signing_not_after), cw = ms(k.compromise_window_start);
  const jumps = [
    ['Now', now], snb && ['Just after the signing window opened', snb + 1000], snb && ['Middle of the signing window', snb + ((sna ?? now) - snb) / 2],
    sna && ['Just after the signing window closed', sna + 1000], cw && ['Before the compromise', snb && snb < cw ? snb + (cw - snb) / 2 : cw - 3600e3], cw && ['Inside the compromise window', cw + 1000],
  ].filter(Boolean);
  const firstFail = res.steps.findIndex((s) => s.status === 'fail');
  return (
    <div className="card sim">
      <div className="sim-in">
        <label className="field"><span className="field-label">Key the signature claims</span>
          <select value={k.key_id} onChange={(e) => setKeyId(e.target.value)}>{doc.keys.map((x) => <option key={x.key_id} value={x.key_id}>{x.state}{x.key_id === doc.primary_key_id ? ' ★' : ''} · …{x.key_id.slice(-16)}</option>)}</select></label>
        <label className="field"><span className="field-label">Signature was MADE at</span><input type="datetime-local" step="1" value={local(signedAt)} onChange={(e) => e.target.value && setSignedAt(fromLocal(e.target.value))} /></label>
        <label className="field"><span className="field-label">We are VERIFYING at</span><input type="datetime-local" step="1" value={local(verifiedAt)} onChange={(e) => e.target.value && setVerifiedAt(fromLocal(e.target.value))} /></label>
        <label className="field"><span className="field-label">Pre-hash</span><select value={prehash} onChange={(e) => setPrehash(e.target.value)}>{PREHASH.map((h) => <option key={h} value={h}>{h || 'none (Pure ML-DSA)'}</option>)}</select></label>
        <label className="field"><span className="field-label">Context</span><input value={context} onChange={(e) => setContext(e.target.value)} /></label>
      </div>
      <div className="chips"><span className="muted">Try:</span>{jumps.map(([l, t]) => <button type="button" key={l} className="chip" onClick={() => setSignedAt(t)}>{l}</button>)}
        <button type="button" className="chip" onClick={() => setVerifiedAt(now + 365 * 864e5)}>Verify a year from now</button></div>

      <MiniTimeline k={k} signedAt={signedAt} verifiedAt={verifiedAt} now={now} />

      <div className={`verdict-bar ${res.allowed ? 'ok' : 'bad'}`} role="status"><b>{res.allowed ? 'TRUSTED' : 'REJECTED'}</b>{res.allowed ? ' — every gate passed.' : ` — ${res.reasons[0]}.`}</div>
      <ol className="gates">
        {res.steps.map((s, i) => { const [ic, cls] = ICON[s.status]; return (
          <li key={s.id} className={`gate ${cls} ${i === firstFail ? 'first' : ''}`}><span className="gi" aria-label={s.status}>{ic}</span><div><b>{s.title}</b><div className="gd">{s.detail}</div></div></li>
        ); })}
      </ol>
      {res.warnings.map((w, i) => <Notice key={i} kind="info">{w}</Notice>)}
      <p className="muted">The simulator runs the same rules as <Mono>signctl verify --trust</Mono> (parity-tested). The bundle is the memory; this page is just the interpreter, with no database and no daemon.</p>
    </div>
  );
}
