import { useRef, useState } from 'react';
import { api, b64, hex, utf8, fromB64, fmtBytes, fmtTime, typeLabel, modeLabel } from '../lib.js';
import { hashBlob } from '../hashing.js';
import { Page, Notice, Field, Progress, Mono, Badge, useAsync } from '../components.jsx';

// PEM -> DER, so a pasted/pem certificate matches what the service signed (it signs DER)
function pemToDer(text) {
  const m = text.match(/-----BEGIN [^-]+-----([\s\S]+?)-----END [^-]+-----/);
  if (!m) return null;
  try { return fromB64(m[1].replace(/\s+/g, '')); } catch { return null; }
}

export default function Verify({ ctx, params }) {
  const { config } = ctx;
  const all = useAsync(() => api('/v1/signatures?limit=500'), []);
  const sigs = all.data?.signatures ?? [];
  const [file, setFile] = useState(null);
  const [text, setText] = useState('');
  const [prog, setProg] = useState(null);
  const [out, setOut] = useState(null); // {matches:[{sig, res, err}], digests:[]}
  const [err, setErr] = useState('');
  const [manual, setManual] = useState(params.get('sig') ?? '');
  const abort = useRef(null);
  const maxMsg = Number(config?.maxMessageBytes ?? 16777216);
  const hashName = (h) => config?.hashes?.find((x) => x.algorithm === h)?.name ?? h;

  const variants = async () => {
    const base = file ?? new Blob([utf8(text)]);
    const v = [{ label: 'as provided', blob: base }];
    if (base.size <= 1 << 20) { const der = pemToDer(await base.text()); if (der) v.push({ label: 'PEM decoded to DER', blob: new Blob([der]) }); }
    return v;
  };

  const verifyOne = async (sig, blob, digest) => {
    const body = { signatureId: sig.signatureId };
    if (sig.mode === 'SIGNING_MODE_HASH_ML_DSA') body.digest = { algorithm: sig.hashAlgorithm, value: b64(digest) };
    else { if (blob.size > maxMsg) throw new Error(`Pure signatures need the whole content (max ${fmtBytes(maxMsg)}).`); body.message = b64(new Uint8Array(await blob.arrayBuffer())); }
    return api('/v1/verify', { method: 'POST', body });
  };

  const run = async () => {
    setErr(''); setOut(null);
    const ac = new AbortController(); abort.current = ac;
    try {
      const algs = [...new Set(sigs.map((s) => s.targetDigest.algorithm))];
      if (!algs.length) throw new Error('Nothing has been signed yet.');
      const found = new Map();
      for (const v of await variants()) {
        for (const alg of algs) {
          const d = await hashBlob(v.blob, alg, (p) => setProg({ ...p, label: `Hashing with ${hashName(alg)}` }), ac.signal);
          const r = await api(`/v1/signatures?limit=50&digest=${hex(d)}`);
          for (const s of r.signatures) if (!found.has(s.signatureId)) found.set(s.signatureId, { sig: s, blob: v.blob, digest: d, via: v.label });
        }
      }
      setProg(null);
      const matches = [];
      for (const m of found.values()) {
        try { matches.push({ ...m, res: await verifyOne(m.sig, m.blob, m.digest) }); } catch (e) { matches.push({ ...m, err: e.message }); }
      }
      setOut({ matches });
    } catch (e) { setProg(null); setErr(e.name === 'AbortError' ? 'Cancelled.' : e.message); }
  };

  const runManual = async () => {
    setErr(''); setOut(null);
    const sig = sigs.find((s) => s.signatureId === manual);
    const ac = new AbortController(); abort.current = ac;
    try {
      const blob = file ?? new Blob([utf8(text)]);
      let d; if (sig.mode === 'SIGNING_MODE_HASH_ML_DSA') d = await hashBlob(blob, sig.hashAlgorithm, (p) => setProg({ ...p, label: `Hashing with ${hashName(sig.hashAlgorithm)}` }), ac.signal);
      setProg(null);
      setOut({ manual: true, matches: [{ sig, res: await verifyOne(sig, blob, d), via: 'chosen by you' }] });
    } catch (e) { setProg(null); setErr(e.name === 'AbortError' ? 'Cancelled.' : e.message); }
  };

  const have = !!file || !!text.trim();
  return (
    <Page title="Verify" lead="Drop the file (or paste the text) and the service finds what was signed. Your browser hashes it locally; only digests are sent, never the file.">
      <Notice kind="info">This page asks the service. Real consumers should verify <b>offline</b> with the downloaded bundle (<Mono>signctl verify</Mono>) against a public key they pinned themselves.</Notice>
      <div className="card">
        <Field label="The file you were given" hint={file ? `${file.name} — ${fmtBytes(file.size)}` : 'Any size. Hashed in your browser.'}>
          <input type="file" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setOut(null); }} />
        </Field>
        {!file && <Field label="…or paste text / PEM certificate"><textarea rows={4} className="mono" value={text} onChange={(e) => { setText(e.target.value); setOut(null); }} /></Field>}
        {prog && <Progress {...prog} onCancel={() => abort.current?.abort()} />}
        <button className="btn primary big" disabled={!have || !!prog || all.loading} onClick={run}>Find what was signed &amp; verify</button>
        {!have && <p className="muted">Choose a file or paste something to enable this.</p>}
      </div>

      {err && <Notice kind="bad">{err}</Notice>}
      {out && out.matches.length === 0 && (
        <Notice kind="bad" title="No signature on record for this content">
          Either it was never signed here, or it has changed since (even one byte), or the signed bytes differ (e.g. a certificate converted between PEM and DER is handled, but other re-encodings are not).
          If you know which signature it should match, use “Check against a specific signature” below.
        </Notice>
      )}
      {out?.matches.map(({ sig, res, err: e, via }) => (
        <div key={sig.signatureId} className={`card verdict ${res?.valid && res.trusted ? 'ok' : 'bad'}`}>
          <div className="verdict-head">
            <Badge kind={res?.valid && res.trusted ? 'ok' : 'bad'}>{res ? (res.valid ? (res.trusted ? 'VALID · TRUSTED' : 'VALID · NOT TRUSTED') : 'INVALID') : 'ERROR'}</Badge>
            <h3>{sig.target.name}</h3>
          </div>
          <p>{res?.detail ?? e}</p>
          <p className="muted">{typeLabel(sig.target.type)} · {modeLabel(sig.mode)}{sig.mode === 'SIGNING_MODE_HASH_ML_DSA' ? ` · ${hashName(sig.hashAlgorithm)}` : ''} · signed {fmtTime(sig.createdAt)} by {sig.actor}{sig.target.service ? ` for ${sig.target.service}` : ''}{sig.reason ? ` · “${sig.reason}”` : ''} · matched {via}</p>
          <p className="muted"><Mono>{sig.signatureId}</Mono> · key <Mono>{sig.keyId}</Mono></p>
        </div>
      ))}

      <details className="card" open={!!params.get('sig')}>
        <summary>Check against a specific signature (when you already know which)</summary>
        <Field label="Signature">
          <select value={manual} onChange={(e) => setManual(e.target.value)}>
            <option value="">Choose…</option>
            {sigs.map((s) => <option key={s.signatureId} value={s.signatureId}>{s.target.name} — {fmtTime(s.createdAt)}</option>)}
          </select>
        </Field>
        <button className="btn" disabled={!manual || !have || !!prog} onClick={runManual}>Verify against this signature</button>
      </details>
    </Page>
  );
}
