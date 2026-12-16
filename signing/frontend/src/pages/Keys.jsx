import { Fragment, useState } from 'react';
import { api, download, fmtBytes, fmtTime } from '../lib.js';
import { RelatedQuestions } from '../continuity.jsx';
import { Page, Notice, StateBadge, Badge, Copy, Mono, Field } from '../components.jsx';
import { ImpactPanel } from '../continuity.jsx';

const win = (k) => !k.signingNotBefore ? 'not yet signing' : `${fmtTime(k.signingNotBefore)} → ${k.signingNotAfter ? fmtTime(k.signingNotAfter) : 'open'}`;

export default function Keys({ ctx }) {
  const { config, keys, reloadKeys, go } = ctx;
  const [ps, setPs] = useState('ML_DSA_65');
  const [label, setLabel] = useState('');
  const [keyId, setKeyId] = useState('');
  const [pending, setPending] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(null);
  const [act, setAct] = useState(null); // {id, kind: 'rotate'|'revoke'}
  const [reason, setReason] = useState('');
  const [overlapH, setOverlapH] = useState('24');
  const [forceRot, setForceRot] = useState(false);
  const lead = Number(config?.minPublishLeadSeconds ?? 0);
  const [cw, setCw] = useState('');
  const [note, setNote] = useState('');
  const primary = keys.find((k) => k.isPrimary);

  const create = async (e) => {
    e.preventDefault(); setBusy(true); setErr(''); setNote('');
    try { const r = await api('/v1/keys', { method: 'POST', body: { parameterSet: ps, label, keyId, pending } });
      setNote(`Created ${r.key.keyId} as ${r.key.state.replace('KEY_STATE_', '')}.`); setLabel(''); setKeyId(''); setPending(false); await reloadKeys(); } catch (x) { setErr(x.message); }
    setBusy(false);
  };
  const call = async (fn) => { setErr(''); setNote(''); try { await fn(); setAct(null); setReason(''); setCw(''); await reloadKeys(); } catch (x) { setErr(x.message); } };
  const retire = (id) => call(() => api('/v1/keys/state', { method: 'POST', body: { keyId: id, state: 'KEY_STATE_RETIRED' } }));
  const revoke = (id) => call(() => api('/v1/keys/state', { method: 'POST', body: { keyId: id, state: 'KEY_STATE_REVOKED', reason, compromiseWindowStart: cw ? new Date(cw).toISOString() : undefined } }));
  const rotate = (id) => call(async () => {
    const r = await api('/v1/keys/rotate', { method: 'POST', body: { newKeyId: id, overlapSeconds: String(Math.round(Number(overlapH || 0) * 3600)), reason, force: forceRot } });
    setNote(`Primary is now ${r.newPrimary.keyId} (trust version ${r.trustVersion}).${r.previousPrimary ? ` ${r.previousPrimary.keyId} may keep signing until ${fmtTime(r.previousPrimary.signingNotAfter)}.` : ''}`);
  });

  return (
    <Page title="Keys" lead="Keys are rotated, not replaced: publish the next key early, switch the primary with an overlap window, and old signatures stay valid.">
      <RelatedQuestions area="lifecycle" label="Key lifecycle & rotation" />
      <Notice kind="warn" title="Demo key storage">
        {config?.keyBackend ?? 'Private seeds'} — private key material lives <b>in Postgres</b> (AES-GCM-wrapped). Fine for a demo; in production keep it in an HSM/KMS.
      </Notice>

      <section className="card">
        <h3>How rotation keeps signing running</h3>
        <ol className="rotation-flow">
          <li><b>1 · Publish</b>Create the next key as <Badge kind="info">Pending</Badge>. Verifiers pick it up from the trust bundle <i>before</i> it signs.</li>
          <li><b>2 · Rotate</b>One click: it becomes the <Badge kind="primary">★ Primary</Badge>. Callers that don't name a key follow it automatically.</li>
          <li><b>3 · Overlap</b>The old key is <Badge kind="warn">Retiring</Badge>: it can still sign for the overlap you choose, so in-flight jobs finish.</li>
          <li><b>4 · Retired</b>Verify-only, kept forever. Everything it signed stays valid.</li>
        </ol>
        <p><a className="btn primary" href="#rotation">Open the live rotation graph → (auto, manual, halt)</a></p>
        <p className="muted">Current primary: <b>{primary ? (primary.label || primary.keyId) : 'none — create a key or promote a pending one'}</b> · <a href="#trust">see the signed trust bundle</a></p>
      </section>

      {err && <Notice kind="bad">{err}</Notice>}
      {note && <Notice kind="ok">{note}</Notice>}

      <form className="card form-row" onSubmit={create}>
        <fieldset className="param-pick">
          <legend>New key — parameter set</legend>
          {config?.parameterSets?.map((p) => (
            <label key={p.name} className={`pick ${ps === p.parameterSet ? 'on' : ''}`}>
              <input type="radio" name="ps" checked={ps === p.parameterSet} onChange={() => setPs(p.parameterSet)} />
              <b>{p.name}</b>
              <span>pk {fmtBytes(p.publicKeyBytes)} · sig {fmtBytes(p.signatureBytes)}</span>
              <span className="muted">λ = {p.lambda}{p.name.endsWith('65') ? ' · recommended default' : ''}</span>
            </label>
          ))}
        </fieldset>
        <div className="grid2">
          <Field label="Key ID (optional)" hint="Readable, never reused: proj-myteam-non-production-2026-02"><input value={keyId} onChange={(e) => setKeyId(e.target.value.toLowerCase())} placeholder="auto-generated if empty" /></Field>
          <Field label="Label (optional)"><input value={label} maxLength={120} onChange={(e) => setLabel(e.target.value)} /></Field>
        </div>
        <label className="check"><input type="checkbox" checked={pending || !!primary} onChange={(e) => setPending(e.target.checked)} disabled={!!primary} />
          Publish only (Pending){primary ? ' — automatic, because a primary already exists' : ' — otherwise the first key becomes the primary immediately'}</label>
        <button className="btn primary" disabled={busy}>{busy ? 'Generating…' : 'Generate key'}</button>
      </form>

      {keys.length === 0 ? <p className="empty">No keys yet. Generate one above.</p> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Key</th><th>Algorithm</th><th>State</th><th>Signing window</th><th>Signatures</th><th></th></tr></thead>
            <tbody>
              {keys.map((k) => (
                <Fragment key={k.keyId}>
                  <tr>
                    <td><b>{k.label || '(no label)'}</b> {k.isPrimary && <Badge kind="primary">★ Primary</Badge>}<br /><Mono>{k.keyId}</Mono>
                      {k.supersededBy && <><br /><span className="muted">→ superseded by <Mono>{k.supersededBy}</Mono></span></>}</td>
                    <td>{config?.parameterSets?.find((p) => p.parameterSet === k.parameterSet)?.name}</td>
                    <td><StateBadge state={k.state} />{k.state === 'KEY_STATE_REVOKED' && k.compromiseWindowStart && <><br /><span className="win">trusted before {fmtTime(k.compromiseWindowStart)}</span></>}</td>
                    <td className="win">{win(k)}</td>
                    <td>{k.signatureCount}</td>
                    <td className="row-actions">
                      <button className="btn tiny" onClick={() => setOpen(open === k.keyId ? null : k.keyId)}>{open === k.keyId ? 'Hide' : 'Public key'}</button>
                      {k.state === 'KEY_STATE_PENDING' && <button className="btn tiny primary" onClick={() => setAct({ id: k.keyId, kind: 'rotate' })}>Make primary…</button>}
                      {['KEY_STATE_ACTIVE', 'KEY_STATE_PENDING', 'KEY_STATE_RETIRING'].includes(k.state) && <button className="btn tiny" onClick={() => setAct({ id: k.keyId, kind: 'retire' })}>{k.state === 'KEY_STATE_RETIRING' ? 'End overlap now' : 'Retire'}</button>}
                      {k.state !== 'KEY_STATE_REVOKED' && <button className="btn tiny danger" onClick={() => setAct({ id: k.keyId, kind: 'revoke' })}>Revoke…</button>}
                    </td>
                  </tr>
                  {act?.id === k.keyId && act.kind === 'rotate' && (
                    <tr><td colSpan={6}>
                      <Notice kind="info" title={`Promote ${k.keyId} to primary`}>
                        {primary ? <>The current primary <Mono>{primary.keyId}</Mono> becomes <b>Retiring</b> and may keep signing for the overlap below, then is verify-only.</> : 'There is no primary right now, so signing resumes immediately.'}
                        {' '}Anyone calling Sign without a key ID switches to the new key automatically.
                      </Notice>
                      <ImpactPanel keyId={k.keyId} action="rotate" />
                      <div className="inline-form">
                        <Field label="Overlap (hours) — old key may still sign" hint="0 = stop the old key immediately. Make it longer than your longest CI job."><input inputMode="decimal" value={overlapH} onChange={(e) => setOverlapH(e.target.value.replace(/[^\d.]/g, ''))} /></Field>
                        <Field label="Reason (audited)"><input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="scheduled rotation, CHG-…" /></Field>
                        {lead > 0 && <label className="check"><input type="checkbox" checked={forceRot} onChange={(e) => setForceRot(e.target.checked)} />Emergency override (skip the {Math.round(lead / 60)} min publish lead time)</label>}
                        <button className="btn primary" onClick={() => rotate(k.keyId)}>Rotate now</button>
                      </div>
                    </td></tr>
                  )}
                  {act?.id === k.keyId && act.kind === 'retire' && (
                    <tr><td colSpan={6}>
                      <Notice kind="info" title={`${k.state === 'KEY_STATE_RETIRING' ? 'End the overlap of' : 'Retire'} ${k.keyId}`}>A retired key never signs again. Everything it signed stays valid.</Notice>
                      <ImpactPanel keyId={k.keyId} action="retire" />
                      <div className="row-actions"><button className="btn primary" onClick={() => retire(k.keyId)}>Confirm</button><button className="btn" onClick={() => setAct(null)}>Cancel</button></div>
                    </td></tr>
                  )}
                  {act?.id === k.keyId && act.kind === 'revoke' && (
                    <tr><td colSpan={6}>
                      <ImpactPanel keyId={k.keyId} action="revoke" compromiseSince={cw ? new Date(cw).toISOString() : ''} />
                      <div className="inline-form">
                        <Field label="Why? (audited, required)"><input autoFocus value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. CI runner image leaked the seed" /></Field>
                        <Field label="Compromise started (optional)" hint="Signatures made BEFORE this stay trusted. Empty = distrust everything this key signed."><input type="datetime-local" value={cw} onChange={(e) => setCw(e.target.value)} /></Field>
                        <button className="btn danger" disabled={!reason.trim()} onClick={() => revoke(k.keyId)}>Revoke permanently</button>
                      </div>
                      {k.isPrimary && <p className="muted">This is the primary: after revoking, signing without a key ID fails until you promote a pending key. Create a pending key first to avoid a gap.</p>}
                    </td></tr>
                  )}
                  {open === k.keyId && (
                    <tr><td colSpan={6}>
                      <dl className="kv">
                        <dt>Fingerprint (SHA-256)</dt><dd><Mono>{k.fingerprintSha256}</Mono> <Copy text={k.fingerprintSha256} /></dd>
                        <dt>Algorithm OID</dt><dd><Mono>{k.algorithmOid}</Mono></dd>
                        <dt>Created</dt><dd>{fmtTime(k.createdAt)} by {k.createdBy}</dd>
                        {k.revokeReason && <><dt>Revoked</dt><dd>{fmtTime(k.revokedAt)} — {k.revokeReason}</dd></>}
                      </dl>
                      <pre className="pem">{k.publicKeyPem}</pre>
                      <div className="row-actions"><Copy text={k.publicKeyPem} label="Copy PEM" /><button className="btn tiny" onClick={() => download(`${k.keyId}.pub.pem`, k.publicKeyPem, 'application/x-pem-file')}>Download .pem</button></div>
                    </td></tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}
