import { useMemo, useRef, useState } from 'react';
import { api, advise, hashOk, TARGET_TYPES, SMALL_TYPES, BYTES_IN_BODY_TYPES, b64, hex, unhex, utf8, fmtBytes, download } from '../lib.js';
import { hashBlob, hashBytes, SLOW } from '../hashing.js';
import { Page, Notice, Field, Ribbon, Progress, Mono, Copy } from '../components.jsx';

const newReq = () => 'req-' + Math.random().toString(36).slice(2, 10);

export default function Sign({ ctx }) {
  const { config, keys, go } = ctx;
  const active = keys.filter((k) => k.signingEnabled);
  const primaryKey = keys.find((k) => k.isPrimary);
  const maxMsg = Number(config?.maxMessageBytes ?? 16777216);

  // 1 — what
  const [type, setType] = useState('TARGET_TYPE_FILE');
  const [name, setName] = useState('');
  const [service, setService] = useState('');
  const [uri, setUri] = useState('');
  const [labelsText, setLabelsText] = useState('');
  // 2 — content
  const [source, setSource] = useState('file'); // file | digest | text
  const [file, setFile] = useState(null);
  const [text, setText] = useState('');
  const [digestHex, setDigestHex] = useState('');
  const [digestSize, setDigestSize] = useState('');
  const [svc, setSvc] = useState({ service: '', environment: 'prod', version: '', note: '' });
  // 3 — method
  const [keyId, setKeyId] = useState('');
  const [modeSel, setModeSel] = useState('auto');
  const [hashSel, setHashSel] = useState('auto');
  const [context, setContext] = useState('');
  // 4 — submit
  const [reason, setReason] = useState('');
  const [prog, setProg] = useState(null);
  const [err, setErr] = useState('');
  const [result, setResult] = useState(null);
  const abort = useRef(null);

  const key = keyId && keyId !== 'primary' ? active.find((k) => k.keyId === keyId) : (primaryKey ?? active[0]);
  const followPrimary = !keyId || keyId === 'primary';
  const [warnings, setWarnings] = useState([]);
  const isService = type === 'TARGET_TYPE_SERVICE';
  const msgOnly = BYTES_IN_BODY_TYPES.has(type) || isService; // always sent as bytes so the server can normalise/validate
  const effSource = isService ? 'text' : source;

  const serviceBytes = useMemo(() => utf8(JSON.stringify({ type: 'service-statement', ...svc }, null, 0)), [svc]);
  const size = effSource === 'file' ? file?.size ?? null : effSource === 'text' ? (isService ? serviceBytes.length : utf8(text).length) : digestSize ? Number(digestSize) : null;

  const adv = advise({ type: msgOnly ? 'TARGET_TYPE_CERTIFICATE' : type, size, source: effSource === 'digest' ? 'digest' : 'content', key, config });
  const mode = modeSel === 'auto' ? adv.mode : modeSel;
  const hashes = config?.hashes ?? [];
  const hashId = hashSel === 'auto' ? (hashOk(hashes.find((h) => h.algorithm === adv.hash) ?? {}, key, config) ? adv.hash : hashes.find((h) => hashOk(h, key, config))?.algorithm) : hashSel;
  const hashInfo = hashes.find((h) => h.algorithm === hashId);
  const digestBytes = (() => { try { return digestHex.trim() ? unhex(digestHex) : null; } catch { return null; } })();
  const digestMismatch = effSource === 'digest' && hashInfo && (!digestBytes || digestBytes.length !== Number(hashInfo.digestBytes));
  const tooBigForPure = mode === 'SIGNING_MODE_PURE' && size != null && size > maxMsg;

  const missing = [];
  if (!key) missing.push('Choose an active signing key (step 3).');
  if (!name.trim()) missing.push('Give the target a name (step 1) — it is what you will search for later.');
  if (effSource === 'file' && !file) missing.push('Choose a file (step 2).');
  if (effSource === 'text' && (isService ? !svc.service.trim() : !text.trim())) missing.push(isService ? 'Enter the service name (step 2).' : 'Paste the content (step 2).');
  if (effSource === 'digest' && !digestBytes) missing.push('Paste the digest as hex (step 2).');
  if (digestMismatch && digestBytes) missing.push(`The digest is ${digestBytes.length} bytes but ${hashInfo?.name} produces ${hashInfo?.digestBytes}: pick the matching hash (step 3).`);
  if (tooBigForPure) missing.push(`Content is larger than Pure mode allows (${fmtBytes(maxMsg)}): set Mode to HashML-DSA (step 3).`);
  if (mode === 'SIGNING_MODE_PURE' && effSource === 'digest') missing.push('A bare digest can only be signed with HashML-DSA: set Mode to HashML-DSA (step 3).');
  const ready = missing.length === 0;

  const labels = Object.fromEntries(labelsText.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf('='); return i < 0 ? [l, ''] : [l.slice(0, i).trim(), l.slice(i + 1).trim()]; }));

  const submit = async () => {
    setErr(''); setResult(null); setWarnings([]);
    const body = { keyId: followPrimary ? '' : key.keyId, mode, context: b64(utf8(context)), reason, requestId: newReq(),
      target: { type, name: name.trim(), uri, service: service || (isService ? svc.service : ''), labels } };
    const ac = new AbortController(); abort.current = ac;
    try {
      const sendMessage = mode === 'SIGNING_MODE_PURE' || msgOnly;
      if (sendMessage) {
        let bytes;
        if (effSource === 'file') { if (file.size > maxMsg) throw new Error(`This file is ${fmtBytes(file.size)}; server-side limit is ${fmtBytes(maxMsg)}.`); bytes = new Uint8Array(await file.arrayBuffer()); }
        else bytes = isService ? serviceBytes : utf8(text);
        body.message = b64(bytes);
        if (mode === 'SIGNING_MODE_HASH_ML_DSA') body.hashAlgorithm = hashId; // server hashes (after PEM->DER normalisation)
      } else {
        let d;
        if (effSource === 'digest') d = digestBytes;
        else if (effSource === 'file') d = await hashBlob(file, hashId, (p) => setProg(p), ac.signal);
        else d = await hashBytes(utf8(text), hashId);
        body.digest = { algorithm: hashId, value: b64(d), sourceSizeBytes: String(size ?? 0) };
      }
      setProg(null);
      const r = await api('/v1/sign', { method: 'POST', body });
      const vm = await api(`/v1/verification-material?signatureId=${r.record.signatureId}`);
      setResult({ ...r, bundle: vm.bundleJson }); setWarnings(r.warnings ?? []);
    } catch (e) { setErr(e.name === 'AbortError' ? 'Cancelled.' : e.message); setProg(null); }
  };

  if (active.length === 0) return <Page title="Sign" lead="You need an active key first."><Notice kind="warn">No key can sign right now (no primary). <button className="btn" onClick={() => go('keys')}>Create or promote one</button></Notice></Page>;

  return (
    <Page title="Sign" lead="Describe what you are signing, give the content, choose how — and see the exact bytes the key will sign before you press the button.">
      {err && <Notice kind="bad" title="Not signed">{err}</Notice>}

      <section className="stepcard">
        <h2><span className="n">1</span> What are you signing?</h2>
        <div className="tiles" role="radiogroup" aria-label="Target type">
          {TARGET_TYPES.map((t) => (
            <label key={t.id} className={`tile ${type === t.id ? 'on' : ''}`}>
              <input type="radio" name="tt" checked={type === t.id} onChange={() => { setType(t.id); if (SMALL_TYPES.has(t.id) && source === 'digest') setSource('file'); }} />
              <b>{t.label}</b><span>{t.hint}</span>
            </label>
          ))}
        </div>
        <div className="grid2">
          <Field label="Name (required)" hint="What people will search for in the audit trail"><input value={name} maxLength={256} onChange={(e) => setName(e.target.value)} placeholder={isService ? 'payments-api 2026.12.1 release approval' : 'release-2026.12.tar.zst'} /></Field>
          <Field label="Target service (optional)" hint="Who will consume this signature"><input value={service} onChange={(e) => setService(e.target.value)} placeholder="payments-api@prod" /></Field>
          <Field label="Location / URI (optional)"><input value={uri} onChange={(e) => setUri(e.target.value)} placeholder="s3://releases/…  or  registry.example/app@sha256:…" /></Field>
          <Field label="Labels (optional, key=value per line)"><textarea rows={2} value={labelsText} onChange={(e) => setLabelsText(e.target.value)} placeholder={'env=prod\nticket=CHG-1042'} /></Field>
        </div>
      </section>

      <section className="stepcard">
        <h2><span className="n">2</span> The content</h2>
        {isService ? (
          <div className="grid2">
            <Field label="Service"><input value={svc.service} onChange={(e) => setSvc({ ...svc, service: e.target.value })} placeholder="payments-api" /></Field>
            <Field label="Environment"><select value={svc.environment} onChange={(e) => setSvc({ ...svc, environment: e.target.value })}><option>prod</option><option>staging</option><option>dev</option></select></Field>
            <Field label="Version / build"><input value={svc.version} onChange={(e) => setSvc({ ...svc, version: e.target.value })} placeholder="2026.12.1" /></Field>
            <Field label="Note"><input value={svc.note} onChange={(e) => setSvc({ ...svc, note: e.target.value })} /></Field>
            <p className="muted span2">The signed content is this canonical statement: <Mono>{new TextDecoder().decode(serviceBytes)}</Mono></p>
          </div>
        ) : (
          <>
            {!msgOnly && (
              <div className="seg-ctl" role="radiogroup" aria-label="Content source">
                {[['file', 'A file on this computer'], ['digest', 'I already have a digest'], ['text', 'Paste text']].map(([v, l]) => (
                  <label key={v} className={source === v ? 'on' : ''}><input type="radio" name="src" checked={source === v} onChange={() => setSource(v)} />{l}</label>
                ))}
              </div>
            )}
            {effSource === 'file' && (
              <Field label={msgOnly ? 'Certificate / key file (PEM or DER)' : 'File'} hint={file ? `${file.name} — ${fmtBytes(file.size)}${file.size > maxMsg ? ' · too big to upload; it will be hashed in your browser' : ''}` : 'Never uploaded when HashML-DSA is used; only its digest leaves your browser. Multi-GB is fine.'}>
                <input type="file" onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f && !name) setName(f.name); }} />
              </Field>
            )}
            {effSource === 'text' && <Field label={msgOnly ? 'Paste PEM' : 'Text'}><textarea rows={5} className="mono" value={text} onChange={(e) => setText(e.target.value)} placeholder={msgOnly ? '-----BEGIN CERTIFICATE-----' : ''} /></Field>}
            {effSource === 'digest' && (
              <div className="grid2">
                <Field label="Digest (hex)" hint={hashInfo ? `${hashInfo.name} needs ${hashInfo.digestBytes} bytes = ${hashInfo.digestBytes * 2} hex chars (from sha512sum, docker inspect, …)` : ''}><input className="mono" value={digestHex} onChange={(e) => setDigestHex(e.target.value)} /></Field>
                <Field label="Size of the original (bytes, optional)" hint="Recorded in the audit trail"><input inputMode="numeric" value={digestSize} onChange={(e) => setDigestSize(e.target.value.replace(/\D/g, ''))} /></Field>
              </div>
            )}
          </>
        )}
      </section>

      <section className="stepcard">
        <h2><span className="n">3</span> How to sign</h2>
        <Notice kind="info" title={`Recommendation: ${adv.mode === 'SIGNING_MODE_PURE' ? 'Pure ML-DSA' : 'HashML-DSA + SHA-512'}`}>
          <ul className="why">{adv.why.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </Notice>
        <div className="grid3">
          <Field label="Signing key" hint={followPrimary ? 'Follows the primary automatically, so key rotation never breaks this request.' : 'Pinned to one key: it stops working when that key leaves its signing window.'}>
            <select value={followPrimary ? 'primary' : key?.keyId} onChange={(e) => setKeyId(e.target.value)}>
              <option value="primary">Current primary{primaryKey ? ` — ${primaryKey.label || primaryKey.keyId}` : ''} (recommended)</option>
              {active.map((k) => <option key={k.keyId} value={k.keyId}>{k.label || k.keyId} — {config?.parameterSets?.find((p) => p.parameterSet === k.parameterSet)?.name}</option>)}
            </select>
          </Field>
          <Field label="Mode">
            <select value={modeSel} onChange={(e) => setModeSel(e.target.value)} disabled={adv.forced}>
              <option value="auto">Recommended ({adv.mode === 'SIGNING_MODE_PURE' ? 'Pure' : 'HashML-DSA'})</option>
              <option value="SIGNING_MODE_PURE">Pure ML-DSA (FIPS 204 Alg. 2)</option>
              <option value="SIGNING_MODE_HASH_ML_DSA">HashML-DSA (FIPS 204 Alg. 4)</option>
            </select>
          </Field>
          <Field label="Pre-hash" hint={mode === 'SIGNING_MODE_PURE' ? 'Not used in Pure mode' : hashInfo && SLOW.has(hashId) ? 'Runs as pure JS in the browser (~10–20 MB/s): avoid for multi-GB, or use signctl.' : 'Collision strength shown; weak ones are disabled for this key'}>
            <select value={hashSel} onChange={(e) => setHashSel(e.target.value)} disabled={mode === 'SIGNING_MODE_PURE'}>
              <option value="auto">Recommended ({hashes.find((h) => h.algorithm === hashId)?.name ?? 'SHA-512'})</option>
              {hashes.map((h) => { const ok = hashOk(h, key, config); return <option key={h.algorithm} value={h.algorithm} disabled={!ok}>{h.name} · {h.collisionBits}-bit{ok ? '' : ' — too weak for this key'}</option>; })}
            </select>
          </Field>
        </div>
        <Field label="Context string (optional)" hint="FIPS 204 domain separation, ≤255 bytes. The verifier must use the same one — e.g. “release-approval”."><input value={context} maxLength={255} onChange={(e) => setContext(e.target.value)} /></Field>
        {tooBigForPure && <Notice kind="bad">Pure mode is capped at {fmtBytes(maxMsg)}. Switch to HashML-DSA.</Notice>}
        {digestMismatch && digestHex && <Notice kind="bad">That digest is {digestBytes ? digestBytes.length : '?'} bytes; {hashInfo?.name} produces {hashInfo?.digestBytes}. Pick the hash that produced it.</Notice>}
      </section>

      <section className="stepcard">
        <h2><span className="n">4</span> Review and sign</h2>
        <Ribbon mode={mode} ctxText={context} hashInfo={hashInfo} digestHex={effSource === 'digest' && digestBytes ? hex(digestBytes) : ''} messageBytes={size} />
        <Field label="Reason / ticket (recommended)" hint="Stored in the audit trail next to your identity"><input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="CHG-1042 — approved by …" /></Field>
        {prog && <Progress {...prog} onCancel={() => abort.current?.abort()} />}
        {!ready && <Notice kind="warn" title="The Sign button is waiting for:"><ul className="why">{missing.map((m, i) => <li key={i}>{m}</li>)}</ul></Notice>}
        <button className="btn primary big" disabled={!ready || !!prog} onClick={submit}>{prog ? 'Hashing…' : mode === 'SIGNING_MODE_HASH_ML_DSA' && effSource === 'file' && !msgOnly ? 'Hash locally & sign' : 'Sign'}</button>
      </section>

      {warnings.map((w, i) => <Notice key={i} kind="warn" title="Heads-up">{w}</Notice>)}
      {result && (
        <section className="result" aria-live="polite">
          <h2>Signed ✓</h2>
          <dl className="kv">
            <dt>Signature ID</dt><dd><Mono>{result.record.signatureId}</Mono> <Copy text={result.record.signatureId} /></dd>
            <dt>Signed with key</dt><dd><Mono>{result.record.keyId}</Mono></dd>
            <dt>Audit event</dt><dd>#{result.record.auditSeq}</dd>
            <dt>Mode</dt><dd>{result.record.mode === 'SIGNING_MODE_PURE' ? 'Pure ML-DSA' : `HashML-DSA with ${hashes.find((h) => h.algorithm === result.record.hashAlgorithm)?.name}`}</dd>
            <dt>Signature</dt><dd>{fmtBytes(atob(result.record.signature).length)}</dd>
          </dl>
          <div className="row-actions">
            <button className="btn primary" onClick={() => download(`${result.record.signatureId}.mldsa.json`, result.bundle)}>Download verification bundle</button>
            <button className="btn" onClick={() => go(`verify?sig=${result.record.signatureId}`)}>Verify it now</button>
            <button className="btn" onClick={() => go(`audit?subject=${result.record.signatureId}`)}>See audit trail</button>
          </div>
        </section>
      )}
    </Page>
  );
}
