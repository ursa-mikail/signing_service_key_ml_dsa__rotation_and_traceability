import { useState } from 'react';
import { api } from '../lib.js';
import { Page, Notice, useAsync } from '../components.jsx';

export default function Start({ ctx }) {
  const { config, keys, go, reloadKeys } = ctx;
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
      {config?.demoMode && !hasKey && (
        <Notice kind="info" title="Want to see it working first?">
          Load a demo key plus four signatures (a service release, a certificate, a 2 MiB “firmware image” signed by digest only, and a public key).{' '}
          <button className="btn primary" disabled={busy} onClick={seed}>{busy ? 'Working…' : 'Load demo data'}</button>
        </Notice>
      )}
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
