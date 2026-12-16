import { useState } from 'react';
import { api, fmtAgo, fmtTime } from './lib.js';
import { Badge, Notice, Mono, useAsync } from './components.jsx';

export const SEV = { critical: 'bad', warning: 'warn', info: 'info' };
const VERDICT_KIND = { pass: 'ok', warn: 'warn', fail: 'bad', unchecked: 'neutral' };
const VERDICT_WORD = { pass: 'Yes', warn: 'Yes, with notes', fail: 'No', unchecked: 'Not checked' };
const CONSUMER_KIND = { current: 'ok', behind: 'warn', stale: 'bad', never_fetched: 'neutral' };
const CONSUMER_WORD = { current: 'Up to date', behind: 'Behind', stale: 'Failing closed', never_fetched: 'Never fetched' };
export const ConsumerStatus = ({ status }) => <Badge kind={CONSUMER_KIND[status]}>{CONSUMER_WORD[status] ?? status}</Badge>;

/** "What happens if I do this?" — shown before rotate / retire / revoke. */
export function ImpactPanel({ keyId, action, compromiseSince }) {
  const qs = `keyId=${encodeURIComponent(keyId)}&action=${action}${compromiseSince ? `&compromiseSince=${encodeURIComponent(compromiseSince)}` : ''}`;
  const r = useAsync(() => api(`/v1/keys/impact?${qs}`), [qs]);
  if (r.loading && !r.data) return <p className="muted">Checking what this would affect…</p>;
  if (r.error) return <Notice kind="bad">{r.error.message}</Notice>;
  const d = r.data;
  return (
    <div className="impact" aria-live="polite">
      <p className="impact-stats">
        <b>{d.signatures_total}</b> signature{d.signatures_total === 1 ? '' : 's'} made with this key
        {d.signatures_total > 0 && <> · <b>{d.signatures_last_30d}</b> in the last 30 days · last one {fmtAgo(d.last_signed_at)}</>}
        {d.services?.length > 0 && <> · services: {d.services.map((s) => `${s.name} (${s.count})`).join(', ')}</>}
      </p>
      {d.warnings.map((w, i) => <Notice key={i} kind="warn">{w}</Notice>)}
      {d.consequences.length > 0 && <ul className="impact-list">{d.consequences.map((c, i) => <li key={i}>{c}</li>)}</ul>}
    </div>
  );
}

/** Three separate answers about one signature: key window · math · would a verifier accept it today. */
export function TracePanel({ signatureId }) {
  const r = useAsync(() => api(`/v1/signatures/trace?signatureId=${encodeURIComponent(signatureId)}`), [signatureId]);
  const [open, setOpen] = useState(true);
  if (r.loading && !r.data) return <p className="muted">Tracing key and validity…</p>;
  if (r.error) return <Notice kind="bad">{r.error.message}</Notice>;
  const t = r.data, v = t.verdicts, k = t.key;
  const cards = [
    ['Was the key allowed to sign then?', v.key_valid_at_signing],
    ['Is the signature mathematically right?', v.cryptographic],
    ['Would a verifier accept it today?', v.accepted_now],
  ];
  return (
    <section className="trace" aria-label="Key and signature validity">
      <h3>Key &amp; validity trace</h3>
      <div className="verdicts">
        {cards.map(([q, x]) => (
          <div key={q} className={`verdict ${x.status}`}>
            <span className="verdict-q">{q}</span>
            <b>{VERDICT_WORD[x.status]}</b>
            <span>{x.summary}</span>
            {x.reasons?.length > 0 && <ul>{x.reasons.map((m, i) => <li key={i}>{m}</li>)}</ul>}
          </div>
        ))}
      </div>
      <p className="muted trace-note">Three different questions: a key can be retired or revoked while an old signature is still good, and a signature can be mathematically fine while policy rejects it.</p>
      <dl className="kv">
        <dt>Signing key</dt><dd><Mono>{k.key_id}</Mono> <Badge kind={VERDICT_KIND[v.key_valid_at_signing.status]}>{t.at_signing.key_role}</Badge> <Badge>{k.state_now.toLowerCase()}</Badge></dd>
        <dt>Trusted from → until</dt><dd>{fmtTime(k.trusted_from)} → {k.trusted_until ? fmtTime(k.trusted_until) : 'still open'}</dd>
        <dt>Why it stopped</dt><dd>{k.end_reason ? <><Badge kind={k.end_reason === 'revoked' ? 'bad' : 'neutral'}>{k.end_reason === 'rotated' ? 'routine rotation' : k.end_reason}</Badge> {k.end_note}</> : 'Still in service'}</dd>
        <dt>Known to verifiers since</dt><dd>trust version {k.published_trust_version || 'unknown (older key)'} · {fmtTime(k.published_at)}</dd>
        {k.compromise_window_start && <><dt>Compromise window</dt><dd>starts {fmtTime(k.compromise_window_start)}</dd></>}
      </dl>
      {t.notes.map((n, i) => <Notice key={i} kind="info">{n}</Notice>)}
      <button type="button" className="btn tiny" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'} timeline</button>
      {open && (
        <ol className="timeline">
          {t.timeline.map((e, i) => (
            <li key={i} className={`tl-${e.kind}`}>
              <time>{fmtTime(e.time)}</time>
              <b>{e.title}</b>{e.detail && <span className="muted"> — {e.detail}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/** "Is it safe to rotate?" — who has (not) seen the pending key yet. */
export function ReadinessCard({ go, compact = false }) {
  const r = useAsync(() => api('/v1/readiness'), []);
  const d = r.data;
  if (!d) return r.error ? <Notice kind="bad">{r.error.message}</Notice> : null;
  const kind = { safe: 'ok', wait: 'warn', unknown: 'info', no_pending: 'info' }[d.verdict];
  const title = { safe: 'Safe to rotate: every verifier has the next key', wait: 'Wait: some verifiers have not seen the next key', unknown: 'No verifiers registered yet', no_pending: 'No next key published yet' }[d.verdict];
  return (
    <section className="card readiness">
      <div className="readiness-head">
        <Notice kind={kind} title={title}>{d.message}</Notice>
      </div>
      {!compact && d.consumers.length > 0 && (
        <ul className="rd-list">
          {d.consumers.map((c) => <li key={c.name}><ConsumerStatus status={c.status} /> <b>{c.name}</b> <span className="muted">{c.detail}</span></li>)}
        </ul>
      )}
      <div className="row-actions">
        <button type="button" className="btn tiny" onClick={r.reload}>Re-check</button>
        {go && <button type="button" className="btn tiny" onClick={() => go('consumers')}>Manage verifiers →</button>}
      </div>
    </section>
  );
}

/** A one-line pointer from any screen to the questions it answers. */
export function RelatedQuestions({ area, label }) {
  return <p className="related muted">Questions this screen answers: <a href={`#questions?area=${area}`}>{label} →</a> · <a href="#questions">all questions &amp; answers</a></p>;
}
