import { useState } from 'react';
import { api } from '../lib.js';
import { Page, Notice, useAsync } from '../components.jsx';
import { COUNTS, ALL } from '../questions.js';

// What people actually come here to do. Each path is a short ordered list; every step is a link.
const PATHS = [
  { title: 'Sign something', steps: [['Create a key (or load demo data)', 'keys'], ['Sign a file, certificate or statement', 'sign'], ['Hand out the verification bundle', 'signatures']] },
  { title: 'Rotate a key safely', steps: [['Publish the next key (Pending)', 'keys'], ['Wait until every verifier has fetched it', 'consumers'], ['Check “safe to rotate?” and promote', 'rotation'], ['Watch the overlap; read Notices', 'notices']] },
  { title: 'Is an old signature still good?', steps: [['Search for it by file name, service, hash or date', 'find'], ['Read the three verdicts (key · math · accepted today)', 'find'], ['Or verify the original file', 'verify']] },
  { title: 'A key may be compromised', steps: [['Publish a new key', 'keys'], ['Revoke the old key with the time it started (see impact)', 'keys'], ['Promote the new key', 'keys'], ['Re-sign what falls inside the window', 'signatures']] },
  { title: 'Am I missing anything?', steps: [['What needs attention right now', 'notices'], ['Who is behind on the trust bundle', 'consumers'], [`All ${ALL.length} questions answered (${COUNTS.no} gaps listed)`, 'questions']] },
];

export default function Start({ ctx }) {
  const { config, keys, go, reloadKeys, feed } = ctx;
  const sigs = useAsync(() => api('/v1/signatures?limit=1'), [keys.length]);
  const [chain, setChain] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const hasKey = keys.length > 0, hasSig = (sigs.data?.signatures?.length ?? 0) > 0;

  const seed = async () => { setBusy(true); setErr(''); try { await api('/v1/demo/seed', { method: 'POST' }); await reloadKeys(); sigs.reload(); } catch (e) { setErr(e.message); } setBusy(false); };
  const verifyChain = async () => { setBusy(true); try { setChain(await api('/v1/audit/verify', { method: 'POST' })); } catch (e) { setErr(e.message); } setBusy(false); };

  const steps = [
    { done: hasKey, title: 'Create a signing key', body: 'Pick ML-DSA-44, -65 or -87. The public half is what everyone else will pin and verify against.', cta: ['Go to Keys', () => go('keys')] },
    { done: hasSig, title: 'Sign something', body: 'A file, image, certificate, public key or service statement. Big files are hashed in your browser — only the digest is sent.', cta: ['Go to Sign', () => go('sign')], disabled: !hasKey },
    { done: hasSig, title: 'Hand out verification material', body: 'For any signature you get a bundle: public key, signature, hash OID and the exact M′. Anyone can verify offline.', cta: ['Go to Signatures', () => go('signatures')], disabled: !hasSig },
    { done: chain?.valid, title: 'Prove the audit trail is intact', body: 'Every key and signing action is a link in a SHA-256 hash chain. Re-compute it to detect any edit or deletion.', cta: ['Verify chain now', verifyChain], disabled: busy },
  ];

  return (
    <Page title="Start here" lead="Four steps from nothing to a signature somebody else can verify — with a tamper-evident record of who did what.">
      {err && <Notice kind="bad">{err}</Notice>}
      {feed && feed.critical + feed.warning > 0 && (
        <Notice kind={feed.critical ? 'bad' : 'warn'} title={`${feed.critical + feed.warning} thing${feed.critical + feed.warning === 1 ? '' : 's'} need your attention`}>
          {feed.notices.filter((n) => n.severity !== 'info').slice(0, 3).map((n) => n.title).join(' · ')}{' '}
          <button className="btn tiny" onClick={() => go('notices')}>See notices →</button>
        </Notice>
      )}
      {config?.demoMode && !hasKey && (
        <Notice kind="info" title="Want to see it working first?">
          Load a demo key plus four signatures (a service release, a certificate, a 2 MiB “firmware image” signed by digest only, and a public key).{' '}
          <button className="btn primary" disabled={busy} onClick={seed}>{busy ? 'Working…' : 'Load demo data'}</button>
        </Notice>
      )}
      <Notice kind="info" title="New here, or feeling lost?">
        The <b>Guided demo</b> walks you through the whole key lifecycle in five minutes, with fake data you cannot break, then points you to the matching real screen.{' '}
        <button className="btn primary" onClick={() => go('demo')}>Start the guided demo →</button>
      </Notice>
      <h2>What do you want to do?</h2>
      <div className="paths">
        {PATHS.map((p) => (
          <article className="card path" key={p.title}>
            <h3>{p.title}</h3>
            <ol>{p.steps.map(([t, pg], i) => <li key={i}><a href={`#${pg}`}>{t}</a></li>)}</ol>
          </article>
        ))}
      </div>
      <h2>First time here? Four steps</h2>
      <ol className="steps">
        {steps.map((s, i) => (
          <li key={i} className={s.done ? 'done' : ''}>
            <span className="step-dot" aria-hidden>{s.done ? '✓' : i + 1}</span>
            <div>
              <h3>{s.title}</h3>
              <p>{s.body}</p>
              <button className="btn" disabled={s.disabled} onClick={s.cta[1]}>{s.cta[0]}</button>
            </div>
          </li>
        ))}
      </ol>
      {chain && <Notice kind={chain.valid ? 'ok' : 'bad'} title={chain.valid ? 'Audit chain intact' : `Audit chain BROKEN at event #${chain.firstBadSeq}`}>{chain.message}</Notice>}

      <h2>Which signing mode?</h2>
      <div className="grid2">
        <article className="card">
          <h3>Pure ML-DSA</h3>
          <p>FIPS 204 Alg. 2. The whole message is sent and signed. Best for <b>small things that are the object itself</b>: certificates, keys, release statements, manifests.</p>
          <p className="muted">Capped at {config ? Math.round(Number(config.maxMessageBytes) / 1048576) : 16} MiB per request.</p>
        </article>
        <article className="card">
          <h3>HashML-DSA</h3>
          <p>FIPS 204 Alg. 4. You hash first (SHA-2, SHA-3 or SHAKE); the signature covers the hash’s OID and digest. Best for <b>big files, images and anything that should not leave your machine</b>.</p>
          <p className="muted">Multi-GB works: hashing streams in constant memory.</p>
        </article>
      </div>
    </Page>
  );
}
