import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, fmtTime } from '../lib.js';
import { RelatedQuestions } from '../continuity.jsx';
import { Page, Notice, Mono, Field } from '../components.jsx';
import { ReadinessCard } from '../continuity.jsx';

// ───────────────────────── data: poll status + keys, keep a server-accurate clock ─────────────────────────
function useRotationData() {
  const [st, setSt] = useState(null);
  const [keys, setKeys] = useState(null);
  const [err, setErr] = useState('');
  const off = useRef(0);
  const load = useCallback(async () => {
    try {
      const [r, k] = await Promise.all([api('/v1/rotation'), api('/v1/keys?limit=80&light=true')]);
      off.current = new Date(r.serverTime).getTime() - Date.now();
      setSt(r); setKeys(k); setErr('');
    } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const fast = st?.policy?.mode === 'auto' && !st?.halted;
  useEffect(() => { const id = setInterval(load, fast ? 1000 : 3000); return () => clearInterval(id); }, [load, fast]);
  return { st, keys, err, load, off };
}
function useNow(off) {
  const [n, setN] = useState(Date.now());
  useEffect(() => { const id = setInterval(() => setN(Date.now()), 200); return () => clearInterval(id); }, []);
  return n + off.current;
}

// ───────────────────────── small helpers ─────────────────────────
const UNITS = [['seconds', 1], ['minutes', 60], ['hours', 3600], ['days', 86400]];
const toSec = (v, u) => Math.round(Number(v || 0) * UNITS.find((x) => x[0] === u)[1]);
function fromSec(sec) {
  sec = Number(sec);
  for (const [u, m] of [...UNITS].reverse()) if (sec >= m && sec % m === 0) return [String(sec / m), u];
  return [String(sec), 'seconds'];
}
export function human(sec) {
  sec = Math.max(0, Math.round(sec));
  if (sec < 90) return `${sec} s`;
  if (sec < 5400) return `${Math.round(sec / 60)} min`;
  if (sec < 172800) return `${(sec / 3600).toFixed(sec % 3600 ? 1 : 0)} h`;
  return `${Math.round(sec / 86400)} days`;
}
const ms = (t) => (t ? new Date(t).getTime() : null);
const clock = (t, withDate) => new Date(t).toLocaleString([], withDate ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400, 172800, 604800, 2592000].map((x) => x * 1000);
const ZOOMS = [['auto', 'Auto'], [30e3, '30 seconds'], [120e3, '2 minutes'], [600e3, '10 minutes'], [3600e3, '1 hour'], [21600e3, '6 hours'], [864e5, '1 day'], [6048e5, '7 days'], [7776e6, '90 days']];
const shortId = (id) => (id.length > 30 ? '…' + id.slice(-28) : id);

const COLOR = { pending: '#4f93b5', active: '#1d7a4b', retiring: '#d19a2a', retired: '#8b9b96', revoked: '#a3343a' };
const MEANING = {
  pending: ['Pending', 'Published, not signing yet. Verifiers can already learn it.'],
  active: ['★ Primary', 'The one key that signs right now.'],
  retiring: ['Retiring', 'Replaced, but may still sign for the overlap window.'],
  retired: ['Retired', 'Verify-only. Everything it signed stays valid, forever.'],
  revoked: ['Revoked', 'Distrusted (compromise).'],
};

// ───────────────────────── 1. plain-language "right now" banner ─────────────────────────
function Banner({ st, keys, now }) {
  const prim = keys?.keys?.find((k) => k.isPrimary);
  const pend = keys?.keys?.filter((k) => k.state === 'KEY_STATE_PENDING') ?? [];
  const p = st.policy;
  const next = st.nextRotationAt ? new Date(st.nextRotationAt).getTime() : null;
  const left = next ? Math.max(0, (next - now) / 1000) : null;
  return (
    <section className={`rbanner ${st.halted ? 'halted' : ''}`} aria-live="polite">
      <div className="rb-row">
        <span className="rb-icon" aria-hidden>{st.halted ? '■' : '★'}</span>
        <div>
          <div className="rb-big">{prim ? <>Signing with <Mono>{prim.keyId}</Mono></> : <>No key is signing — {st.pendingCount ? 'promote a pending key' : 'create a key'}</>}</div>
          <div className="rb-sub">{pend.length ? <>Next key <Mono>{pend[pend.length - 1].keyId}</Mono> is published and waiting{pend.length > 1 ? ` (+${pend.length - 1} more)` : ''}.</> : 'No next key is published yet.'}</div>
        </div>
      </div>
      <div className="rb-row rb-state">
        {st.halted ? (
          <><span className="pill bad">ROTATION HALTED</span><span>by <b>{st.haltedBy}</b> — “{st.haltedReason}”. Signing continues with the current primary; nothing will rotate until you resume.</span></>
        ) : p.mode === 'auto' ? (
          <><span className="pill ok">AUTO</span><span>Rotating every <b>{human(p.intervalSeconds)}</b> (old key keeps signing {human(p.overlapSeconds)} after each rotation). Next rotation in <b className="count">{left != null ? (left < 10 ? left.toFixed(1) : Math.round(left)) : '…'} s</b>.</span></>
        ) : (
          <><span className="pill">MANUAL</span><span>Nothing rotates by itself. Press <b>Rotate now</b> when you want to switch keys.</span></>
        )}
      </div>
    </section>
  );
}

// ───────────────────────── 2. lifecycle flow with live counts ─────────────────────────
function Flow({ counts }) {
  const c = (k) => Number(counts?.[k] ?? 0);
  const box = (k, key, n) => (
    <div className={`fl-box ${key}`} key={key}>
      <div className="fl-n">{n}</div>
      <b>{MEANING[key][0]}</b>
      <span>{MEANING[key][1]}</span>
    </div>
  );
  return (
    <section className="flow" aria-label="Key lifecycle with current counts">
      {box('PENDING', 'pending', c('PENDING'))}<span className="fl-arrow" aria-hidden>publish → <i>rotate</i> →</span>
      {box('ACTIVE', 'active', c('ACTIVE'))}<span className="fl-arrow" aria-hidden>replaced →</span>
      {box('RETIRING', 'retiring', c('RETIRING'))}<span className="fl-arrow" aria-hidden>overlap ends →</span>
      {box('RETIRED', 'retired', c('RETIRED'))}
      <div className="fl-rev">{box('REVOKED', 'revoked', c('REVOKED'))}<span className="muted">from any state, on compromise</span></div>
    </section>
  );
}

// ───────────────────────── 3. the timeline graph ─────────────────────────
function segmentsFor(k, byId, now) {
  const created = ms(k.createdAt), snb = ms(k.signingNotBefore), sna = ms(k.signingNotAfter);
  const succ = k.supersededBy ? byId[k.supersededBy] : null;
  const supersededAt = succ ? ms(succ.signingNotBefore) : null;
  const retiredAt = ms(k.retiredAt), revokedAt = ms(k.revokedAt);
  const INF = Infinity, out = [];
  const add = (kind, a, b, extra = {}) => { if (a != null && b != null && b > a) out.push({ kind, a, b, ...extra }); };
  const st = k.state;
  const stop = revokedAt ?? retiredAt ?? null;
  if (snb) add('pending', created, snb); else add('pending', created, stop ?? INF, { open: stop == null });
  if (snb) {
    const endActive = supersededAt ?? stop ?? (st === 'KEY_STATE_ACTIVE' ? INF : snb);
    add('active', snb, endActive, { open: endActive === INF });
    if (supersededAt) add('retiring', supersededAt, Math.min(sna ?? supersededAt, revokedAt ?? INF), { future: false });
  }
  if (st === 'KEY_STATE_RETIRING' && sna && sna > now) add('retired', sna, INF, { future: true, open: true });
  if (st === 'KEY_STATE_RETIRED') add('retired', sna ?? retiredAt ?? supersededAt ?? created, INF, { open: true });
  if (st === 'KEY_STATE_REVOKED') {
    add('revoked', revokedAt, INF, { open: true });
    if (k.compromiseWindowStart) out.push({ kind: 'compromise', a: ms(k.compromiseWindowStart), b: revokedAt });
  }
  return { segs: out, supersededAt, succ };
}

function Timeline({ keys, st, now, zoom, rows }) {
  const list = keys.keys.slice(0, rows);
  const byId = useMemo(() => Object.fromEntries(keys.keys.map((k) => [k.keyId, k])), [keys]);
  const p = st.policy;
  let W;
  if (zoom !== 'auto') W = Number(zoom);
  else if (p.mode === 'auto') W = Math.max(30e3, Number(p.intervalSeconds) * 1000 * 6);
  else {
    const oldest = Math.min(...list.map((k) => ms(k.createdAt)));
    W = Math.max(120e3, (now - oldest) * 1.25);
  }
  const t0 = now - W * 0.8, t1 = now + W * 0.2;
  const VW = 1000, LBL = 230, X0 = LBL + 10, X1 = VW - 12, TOP = 52, LH = 30, GAP = 8;
  const H = TOP + list.length * (LH + GAP) + 16;
  const x = (t) => X0 + ((Math.min(Math.max(t, t0), t1) - t0) / (t1 - t0)) * (X1 - X0);
  const step = STEPS.find((s) => W / s <= 8) ?? STEPS[STEPS.length - 1];
  const ticks = []; for (let t = Math.ceil(t0 / step) * step; t < t1; t += step) ticks.push(t);
  const withDate = W > 20 * 3600e3;
  const laneY = Object.fromEntries(list.map((k, i) => [k.keyId, TOP + i * (LH + GAP)]));
  const nextAt = st.nextRotationAt ? new Date(st.nextRotationAt).getTime() : null;

  return (
    <div className="tl-wrap">
      <svg viewBox={`0 0 ${VW} ${H}`} className="tl" role="img" aria-label={`Key lifecycle timeline, ${list.length} keys. Primary: ${st.primaryKeyId || 'none'}.`}>
        <defs>
          <pattern id="hPending" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill={COLOR.pending} /><rect width="3" height="8" fill="#fff" opacity=".28" /></pattern>
          <pattern id="hRetired" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill={COLOR.retired} /><rect width="3" height="8" fill="#fff" opacity=".35" /></pattern>
          <pattern id="hComp" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#a3343a" opacity=".25" /><rect width="2" height="6" fill="#a3343a" /></pattern>
          <pattern id="hHalt" width="10" height="10" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="10" height="10" fill="#a3343a" opacity=".07" /><rect width="3" height="10" fill="#a3343a" opacity=".16" /></pattern>
          <marker id="arr" viewBox="0 0 8 8" refX="6" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8z" fill="#14202a" /></marker>
        </defs>
        {/* axis */}
        <line x1={X0} x2={X1} y1={TOP - 10} y2={TOP - 10} stroke="#c3cfca" />
        {ticks.map((t) => (<g key={t}><line x1={x(t)} x2={x(t)} y1={TOP - 14} y2={H - 10} stroke="#dbe4e0" strokeDasharray="2 4" /><text x={x(t)} y={TOP - 18} textAnchor="middle" className="ax">{clock(t, withDate)}</text></g>))}
        {/* halted overlay (future is frozen) */}
        {st.halted && <g><rect x={x(now)} y={TOP - 8} width={X1 - x(now)} height={H - TOP - 6} fill="url(#hHalt)" /><text transform={`translate(${(x(now) + X1) / 2 + 6} ${(TOP + H) / 2}) rotate(-90)`} textAnchor="middle" className="haltTxt">ROTATION HALTED</text></g>}
        {/* lanes */}
        {list.map((k) => {
          const { segs } = segmentsFor(k, byId, now);
          const y = laneY[k.keyId];
          const label = k.isPrimary ? '★ ' : '';
          return (
            <g key={k.keyId}>
              <rect x="0" y={y - 3} width={VW} height={LH + 6} fill={k.isPrimary ? '#e6f3ec' : 'transparent'} opacity={k.isPrimary ? 0.8 : 1} />
              <text x="8" y={y + 13} className="lbl">{label}{shortId(k.keyId)}</text>
              <text x="8" y={y + 25} className="lbl2">{MEANING[({ KEY_STATE_PENDING: 'pending', KEY_STATE_ACTIVE: 'active', KEY_STATE_RETIRING: 'retiring', KEY_STATE_RETIRED: 'retired', KEY_STATE_REVOKED: 'revoked' })[k.state]][0].replace('★ ', '')}</text>
              {segs.map((s, i) => {
                const a = x(s.a), b = x(s.b === Infinity ? t1 : s.b);
                if (b - a < 0.5 || s.a > t1 || (s.b !== Infinity && s.b < t0)) return null;
                const fill = s.kind === 'pending' ? 'url(#hPending)' : s.kind === 'retired' ? 'url(#hRetired)' : s.kind === 'compromise' ? 'url(#hComp)' : COLOR[s.kind];
                const name = s.kind === 'compromise' ? 'Compromise window' : MEANING[s.kind][0];
                return (
                  <g key={i}>
                    <rect x={a} y={y} width={b - a} height={LH} rx="4" fill={fill} opacity={s.future ? 0.45 : s.kind === 'compromise' ? 1 : 0.95} stroke={s.future ? COLOR[s.kind] : 'none'} strokeDasharray={s.future ? '4 3' : undefined}>
                      <title>{`${k.keyId}\n${name}: ${clock(s.a, true)} → ${s.b === Infinity ? 'open-ended' : clock(s.b, true)}${s.future ? ' (scheduled)' : ''}`}</title>
                    </rect>
                    {b - a > 70 && s.kind !== 'compromise' && <text x={a + 8} y={y + 19} className="seg">{s.kind === 'active' ? '★ signing' : s.kind === 'retiring' ? 'still signs (overlap)' : s.kind === 'retired' ? 'verify-only' : s.kind === 'pending' ? 'published, waiting' : 'revoked'}</text>}
                  </g>
                );
              })}
            </g>
          );
        })}
        {/* handover arrows: old key → new key at the rotation instant */}
        {list.map((k) => {
          const succ = k.supersededBy ? byId[k.supersededBy] : null;
          if (!succ || laneY[succ.keyId] == null) return null;
          const at = ms(succ.signingNotBefore);
          if (!at || at < t0 || at > t1) return null;
          const xa = x(at), y1 = laneY[k.keyId] + LH / 2, y2 = laneY[succ.keyId] + LH / 2;
          return <g key={'h' + k.keyId}><path d={`M${xa} ${y1} L${xa} ${y2 + (y2 < y1 ? 6 : -6)}`} stroke="#14202a" strokeWidth="1.6" markerEnd="url(#arr)" /><circle cx={xa} cy={y1} r="3.2" fill="#14202a"><title>{`Rotation at ${clock(at, true)}: signing handed over to ${succ.keyId}`}</title></circle></g>;
        })}
        {/* next rotation marker */}
        {nextAt && !st.halted && nextAt > t0 && nextAt < t1 && <g><line x1={x(nextAt)} x2={x(nextAt)} y1={TOP - 14} y2={H - 10} stroke="#1d7a4b" strokeWidth="2" strokeDasharray="6 4" /><text x={x(nextAt)} y={H - 1} textAnchor="middle" className="nextTxt">next rotation</text></g>}
        {/* now line */}
        <line x1={x(now)} x2={x(now)} y1={TOP - 14} y2={H - 10} stroke="#14202a" strokeWidth="2" />
        <rect x={x(now) - 22} y={TOP - 36} width="44" height="16" rx="8" fill="#14202a" /><text x={x(now)} y={TOP - 24.5} textAnchor="middle" className="nowTxt">NOW</text>
      </svg>
    </div>
  );
}

function Legend() {
  return (
    <ul className="legend" aria-label="Legend">
      {Object.entries(MEANING).map(([k, [n, d]]) => (
        <li key={k}><i className={`sw ${k}`} /><b>{n}</b> {d}</li>
      ))}
      <li><svg width="22" height="12" aria-hidden><path d="M2 2 L2 10" stroke="#14202a" strokeWidth="2" /><circle cx="2" cy="2" r="2.5" fill="#14202a" /></svg><b>Handover</b> the instant signing moves from the old key to the new one.</li>
    </ul>
  );
}

// ───────────────────────── 4. controls ─────────────────────────
function Controls({ st, load, keys, lead }) {
  const p = st.policy;
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState('');
  // manual
  const [ovV, setOvV] = useState(() => fromSec(p.overlapSeconds)[0]);
  const [ovU, setOvU] = useState(() => fromSec(p.overlapSeconds)[1]);
  const [why, setWhy] = useState('');
  const [force, setForce] = useState(false);
  // auto
  const [mode, setMode] = useState(p.mode);
  const [ivV, setIvV] = useState(() => fromSec(p.intervalSeconds)[0]);
  const [ivU, setIvU] = useState(() => fromSec(p.intervalSeconds)[1]);
  const [aoV, setAoV] = useState(() => fromSec(p.overlapSeconds)[0]);
  const [aoU, setAoU] = useState(() => fromSec(p.overlapSeconds)[1]);
  const [ps, setPs] = useState(p.parameterSet);
  const [haltWhy, setHaltWhy] = useState('');
  const dirty = useRef(false);
  const touch = (f) => (v) => { dirty.current = true; f(v); };
  useEffect(() => { if (!dirty.current) { setMode(p.mode); [setIvV, setIvU].forEach((f, i) => f(fromSec(p.intervalSeconds)[i])); [setAoV, setAoU].forEach((f, i) => f(fromSec(p.overlapSeconds)[i])); setPs(p.parameterSet); } }, [p.mode, p.intervalSeconds, p.overlapSeconds, p.parameterSet]);

  const run = async (name, fn) => { setBusy(name); setMsg(null); try { await fn(); await load(); } catch (e) { setMsg({ kind: 'bad', text: e.message }); } setBusy(''); };
  const rotateNow = () => run('now', async () => {
    const r = await api('/v1/keys/rotate-now', { method: 'POST', body: { overlapSeconds: String(toSec(ovV, ovU)), reason: why, force } });
    setMsg({ kind: 'ok', text: `Rotated: ${r.newPrimary.keyId} is now the primary.${r.previousPrimary ? ` ${r.previousPrimary.keyId} keeps signing until ${fmtTime(r.previousPrimary.signingNotAfter)}.` : ''}` });
  });
  const save = () => run('save', async () => {
    await api('/v1/rotation/policy', { method: 'POST', body: { policy: { mode, intervalSeconds: String(toSec(ivV, ivU)), overlapSeconds: String(toSec(aoV, aoU)), parameterSet: ps, keyPrefix: 'auto' } } });
    dirty.current = false;
    setMsg({ kind: 'ok', text: mode === 'auto' ? `Automatic rotation is ON: every ${human(toSec(ivV, ivU))}.` : 'Automatic rotation is OFF (manual only).' });
  });
  const halt = () => run('halt', async () => { await api('/v1/rotation/halt', { method: 'POST', body: { reason: haltWhy } }); setHaltWhy(''); setMsg({ kind: 'warn', text: 'Rotation halted. Signing continues with the current primary.' }); });
  const resume = () => run('resume', async () => { await api('/v1/rotation/resume', { method: 'POST' }); setMsg({ kind: 'ok', text: 'Rotation resumed.' + (p.mode === 'auto' ? ' The interval restarts from now.' : '') }); });
  const ivSec = toSec(ivV, ivU), aoSec = toSec(aoV, aoU);
  const presets = [['3 s (demo)', 3, 'seconds'], ['1 min', 1, 'minutes'], ['1 hour', 1, 'hours'], ['1 day', 1, 'days'], ['30 days', 30, 'days'], ['90 days', 90, 'days']];
  const minI = Number(st.minIntervalSeconds ?? 1);

  return (
    <>
      {msg && <Notice kind={msg.kind}>{msg.text}</Notice>}
      <div className="ctl-grid">
        <section className="card ctl">
          <h3><span className="ctl-n">A</span> Rotate now <span className="muted">(manual, immediate)</span></h3>
          <p>Promotes the next key right now. The current primary keeps signing for the overlap below, then becomes verify-only.</p>
          <div className="grid2">
            <Field label="Overlap"><span className="unit"><input inputMode="decimal" value={ovV} onChange={(e) => setOvV(e.target.value.replace(/[^\d.]/g, ''))} /><select value={ovU} onChange={(e) => setOvU(e.target.value)}>{UNITS.map(([u]) => <option key={u}>{u}</option>)}</select></span></Field>
            <Field label="Reason (audited)"><input value={why} onChange={(e) => setWhy(e.target.value)} placeholder="optional" /></Field>
          </div>
          {lead > 0 && <label className="check"><input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />Emergency override: skip the {human(lead)} publish lead time (audited)</label>}
          {lead > 0 && !force && <p className="muted">Safety rule: a new key must have been published as <b>Pending</b> for at least <b>{human(lead)}</b> before it can sign, so every verifier already knows it. If no pending key is old enough, publish one now and rotate later.</p>}
          <button className="btn primary big" disabled={st.halted || !!busy} onClick={rotateNow}>{busy === 'now' ? 'Rotating…' : 'Rotate now'}</button>
          {st.halted && <p className="muted">Disabled: rotation is halted. Resume it in box C.</p>}
        </section>

        <section className="card ctl">
          <h3><span className="ctl-n">B</span> Automatic rotation</h3>
          <div className="seg-ctl" role="radiogroup" aria-label="Rotation mode">
            {[['manual', 'Off (manual only)'], ['auto', 'On (automatic)']].map(([v, l]) => (
              <label key={v} className={mode === v ? 'on' : ''}><input type="radio" name="rmode" checked={mode === v} onChange={() => touch(setMode)(v)} />{l}</label>
            ))}
          </div>
          {mode === 'auto' && (
            <>
              <Field label="Rotate every">
                <span className="unit"><input inputMode="decimal" value={ivV} onChange={(e) => touch(setIvV)(e.target.value.replace(/[^\d.]/g, ''))} /><select value={ivU} onChange={(e) => touch(setIvU)(e.target.value)}>{UNITS.map(([u]) => <option key={u}>{u}</option>)}</select></span>
              </Field>
              <div className="chips">{presets.map(([l, v, u]) => <button type="button" key={l} className={`chip ${ivV === String(v) && ivU === u ? 'on' : ''}`} onClick={() => { touch(setIvV)(String(v)); touch(setIvU)(u); }}>{l}</button>)}</div>
              <Field label="Old key keeps signing for (overlap)">
                <span className="unit"><input inputMode="decimal" value={aoV} onChange={(e) => touch(setAoV)(e.target.value.replace(/[^\d.]/g, ''))} /><select value={aoU} onChange={(e) => touch(setAoU)(e.target.value)}>{UNITS.map(([u]) => <option key={u}>{u}</option>)}</select></span>
              </Field>
              <Field label="Algorithm of new keys"><select value={ps} onChange={(e) => touch(setPs)(e.target.value)}><option value="ML_DSA_44">ML-DSA-44</option><option value="ML_DSA_65">ML-DSA-65 (recommended)</option><option value="ML_DSA_87">ML-DSA-87</option></select></Field>
              {ivSec < minI && <Notice kind="bad">Minimum interval is {minI} s.</Notice>}
              {ivSec < 60 && ivSec >= minI && <Notice kind="warn">Demo speed: a new key is created every {human(ivSec)}. The trust bundle and audit log grow with every key — use days or weeks for real deployments.</Notice>}
              {aoSec > ivSec && <Notice kind="info">Overlap is longer than the interval, so several old keys will be allowed to sign at the same time. That's fine, just intentional.</Notice>}
              <p className="muted">Each interval, the service rotates in the already-published pending key, then publishes the next one — so verifiers always know the next key before it signs.</p>
            </>
          )}
          <button className="btn primary" disabled={!!busy || (mode === 'auto' && ivSec < minI)} onClick={save}>{busy === 'save' ? 'Saving…' : mode === 'auto' ? 'Save & start' : 'Save (turn off)'}</button>
        </section>

        <section className={`card ctl ${st.halted ? 'halt-on' : ''}`}>
          <h3><span className="ctl-n danger">C</span> Halt rotation</h3>
          {!st.halted ? (
            <>
              <p>The emergency brake. <b>Stops all rotation</b> (automatic and manual) immediately.</p>
              <ul className="why"><li>Signing <b>continues</b> with the current primary.</li><li>Verification is unaffected.</li><li>You can still retire or revoke keys.</li></ul>
              <Field label="Why? (required, audited)"><input value={haltWhy} onChange={(e) => setHaltWhy(e.target.value)} placeholder="e.g. incident 42, freeze window" /></Field>
              <button className="btn danger big" disabled={!haltWhy.trim() || !!busy} onClick={halt}>{busy === 'halt' ? 'Halting…' : 'HALT rotation'}</button>
            </>
          ) : (
            <>
              <Notice kind="bad" title="Rotation is halted"><b>{st.haltedBy}</b> at {fmtTime(st.haltedAt)}: “{st.haltedReason}”</Notice>
              <p>No key will rotate until you resume. {p.mode === 'auto' ? 'The automatic interval restarts from the moment you resume.' : ''}</p>
              <button className="btn primary big" disabled={!!busy} onClick={resume}>{busy === 'resume' ? 'Resuming…' : 'Resume rotation'}</button>
            </>
          )}
        </section>
      </div>
    </>
  );
}

// ───────────────────────── page ─────────────────────────
export default function Rotation({ ctx }) {
  const { st, keys, err, load, off } = useRotationData();
  const now = useNow(off);
  const [zoom, setZoom] = useState('auto');
  const [rows, setRows] = useState(10);
  if (err && !st) return <Page title="Rotation"><Notice kind="bad">{err}</Notice></Page>;
  if (!st || !keys) return <Page title="Rotation"><p className="empty">Loading…</p></Page>;
  return (
    <Page title="Rotation" lead="Watch every key move through its life: published → primary → still signing for an overlap → verify-only. Rotate by hand, on a timer, or freeze it.">
      <RelatedQuestions area="rotation" label="Rotation design" />
      <ReadinessCard go={ctx?.go} />
      <Banner st={st} keys={keys} now={now} />
      <Flow counts={keys.countsByState} />
      <section className="card tlcard">
        <div className="tl-head">
          <h2>Timeline</h2>
          <div className="tl-opts">
            <label>Window <select value={zoom} onChange={(e) => setZoom(e.target.value)}>{ZOOMS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
            <label>Keys shown <select value={rows} onChange={(e) => setRows(Number(e.target.value))}>{[6, 10, 20, 40].map((n) => <option key={n}>{n}</option>)}</select></label>
          </div>
        </div>
        {keys.keys.length === 0 ? <p className="empty">No keys yet. Create one on the Keys page.</p> : <Timeline keys={keys} st={st} now={now} zoom={zoom} rows={rows} />}
        <Legend />
        <p className="muted">Showing the newest {Math.min(rows, keys.keys.length)} of {keys.total} keys. Older keys stay verify-only forever and remain listed in the <a href="#trust">trust bundle</a> and on <a href="#keys">Keys</a>.</p>
      </section>
      <h2>Controls</h2>
      <Controls st={st} load={load} keys={keys} lead={Number(ctx?.config?.minPublishLeadSeconds ?? 0)} />
    </Page>
  );
}
