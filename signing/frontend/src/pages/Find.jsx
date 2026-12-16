import { useEffect, useState } from 'react';
import { api, fmtTime, fmtAgo } from '../lib.js';
import { Page, Notice, Badge, Mono, useAsync } from '../components.jsx';
import { TracePanel, RelatedQuestions } from '../continuity.jsx';

const iso = (d) => d.toISOString().slice(0, 10);
const days = (n) => { const d = new Date(); d.setDate(d.getDate() - n); return iso(d); };

function KeyAtPanel() {
  const [t, setT] = useState('');
  const r = useAsync(() => (t ? api(`/v1/keys/at?time=${encodeURIComponent(t)}`) : Promise.resolve(null)), [t]);
  const d = r.data;
  return (
    <section className="card">
      <h3>Which key was in service on a given day?</h3>
      <p className="muted">Pick a date (or date and time). You get the primary key and any older keys still allowed to sign in their overlap window.</p>
      <label className="field inline"><span>Date and time</span><input type="datetime-local" value={t ? t.slice(0, 16) : ''} onChange={(e) => setT(e.target.value ? new Date(e.target.value).toISOString() : '')} /></label>
      {r.error && <Notice kind="bad">{r.error.message}</Notice>}
      {d && (
        <div>
          <Notice kind={d.primary ? 'ok' : 'warn'}>{d.message}</Notice>
          {[d.primary, ...d.also_allowed].filter(Boolean).map((k) => (
            <p key={k.key_id}><Badge kind={k.role === 'primary' ? 'ok' : 'warn'}>{k.role}</Badge> <b>{k.label || k.key_id}</b> <Mono>{k.key_id}</Mono> <span className="muted">allowed {fmtTime(k.from)} → {k.until ? fmtTime(k.until) : 'still open'} · now {k.state_now.toLowerCase()} · {k.signatures_total} signatures</span></p>
          ))}
        </div>
      )}
    </section>
  );
}

export default function Find({ ctx, params }) {
  const { go } = ctx;
  const [q, setQ] = useState(params?.get('q') ?? '');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [open, setOpen] = useState(null); // signature id whose trace is expanded
  const qs = `q=${encodeURIComponent(q)}${from ? `&from=${from}` : ''}${to ? `&to=${to}` : ''}&limit=50`;
  const r = useAsync(() => api(`/v1/search?${qs}`), [qs]);
  const d = r.data;
  useEffect(() => { setQ(params?.get('q') ?? ''); }, [params?.get('q')]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (d && params?.get('open') === 'signature' && d.signatures.length === 1) setOpen(d.signatures[0].id); }, [d]); // eslint-disable-line react-hooks/exhaustive-deps
  const chip = (label, f, t) => <button type="button" className="btn tiny" onClick={() => { setFrom(f); setTo(t); }}>{label}</button>;

  return (
    <Page title="Find" lead="Look up any signature, key or verifier by what you remember: a file name, a service, who signed it, a key label, the first characters of a hash, or roughly when. Open a signature to see which key signed it and whether it is still valid.">
      <RelatedQuestions area="trace" label="Traceability" />
      <form className="card find-form" onSubmit={(e) => e.preventDefault()}>
        <label className="field"><span>What are you looking for?</span><input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="e.g. release alice, payments-api, 9f3a1c, key label" /></label>
        <div className="grid2">
          <label className="field"><span>From date (optional)</span><input type="date" value={from} onChange={(e) => setFrom(e.target.value)} /></label>
          <label className="field"><span>To date (optional)</span><input type="date" value={to} onChange={(e) => setTo(e.target.value)} /></label>
        </div>
        <div className="row-actions"><span className="muted">Quick ranges:</span>{chip('Today', iso(new Date()), iso(new Date()))}{chip('Last 7 days', days(7), iso(new Date()))}{chip('Last 30 days', days(30), iso(new Date()))}{chip('Any time', '', '')}</div>
        <p className="muted">All words must match. Several words narrow the search: “release alice” finds what alice signed that mentions release.</p>
      </form>
      {r.error && <Notice kind="bad">{r.error.message}</Notice>}
      {d && d.hint && <Notice kind="info">{d.hint}</Notice>}

      {d && d.keys.length > 0 && (
        <>
          <h2>Keys ({d.keys.length})</h2>
          <ul className="finds">{d.keys.map((h) => (
            <li key={h.id}><b>{h.title}</b> <Badge>{h.state?.toLowerCase()}</Badge><br /><span className="muted">{h.subtitle}</span>
              <div className="row-actions"><button className="btn tiny" onClick={() => go('keys')}>Open in Keys →</button><button className="btn tiny" onClick={() => setQ(h.id)}>Show its signatures</button></div></li>))}</ul>
        </>
      )}
      {d && d.signatures.length > 0 && (
        <>
          <h2>Signatures ({d.signature_total}{d.signature_total > d.signatures.length ? `, showing ${d.signatures.length}` : ''})</h2>
          <ul className="finds">{d.signatures.map((h) => (
            <li key={h.id} className={open === h.id ? 'sel' : ''}>
              <b>{h.title}</b> <span className="muted">{fmtTime(h.time)} ({fmtAgo(h.time)})</span><br /><span className="muted">{h.subtitle}</span>
              <div className="row-actions"><button className="btn tiny" onClick={() => setOpen(open === h.id ? null : h.id)}>{open === h.id ? 'Hide' : 'Which key, and is it valid?'}</button><button className="btn tiny" onClick={() => go('signatures')}>Open in Signatures →</button></div>
              {open === h.id && <TracePanel signatureId={h.id} />}
            </li>))}</ul>
        </>
      )}
      {d && d.verifiers.length > 0 && (
        <>
          <h2>Verifiers ({d.verifiers.length})</h2>
          <ul className="finds">{d.verifiers.map((h) => <li key={h.id}><b>{h.title}</b><br /><span className="muted">{h.subtitle}</span><div className="row-actions"><button className="btn tiny" onClick={() => go('consumers')}>Open Verifiers →</button></div></li>)}</ul>
        </>
      )}
      <KeyAtPanel />
    </Page>
  );
}
