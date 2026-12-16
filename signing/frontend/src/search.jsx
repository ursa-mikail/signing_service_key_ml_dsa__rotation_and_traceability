import { useEffect, useId, useRef, useState } from 'react';
import { api, fmtTime } from './lib.js';

const ICON = { signature: '✍', key: '🔑', verifier: '🛰' };
const LABEL = { signature: 'Signatures', key: 'Keys', verifier: 'Verifiers' };

/** Search box with autocomplete over signatures, keys and verifiers. Enter opens the full Find page. */
export function SearchBox({ go }) {
  const [q, setQ] = useState('');
  const [res, setRes] = useState(null);
  const [open, setOpen] = useState(false);
  const [hi, setHi] = useState(-1);
  const box = useRef(null);
  const id = useId();

  useEffect(() => {
    const t = q.trim();
    if (t.length < 2) { setRes(null); return undefined; }
    let live = true;
    const h = setTimeout(() => api(`/v1/search?limit=5&q=${encodeURIComponent(t)}`).then((d) => live && setRes(d), () => live && setRes(null)), 180);
    return () => { live = false; clearTimeout(h); };
  }, [q]);
  useEffect(() => { const f = (e) => { if (box.current && !box.current.contains(e.target)) setOpen(false); }; document.addEventListener('mousedown', f); return () => document.removeEventListener('mousedown', f); }, []);

  const items = res ? [...res.signatures, ...res.keys, ...res.verifiers] : [];
  const pick = (h) => { setOpen(false); go(`find?q=${encodeURIComponent(h.id)}&open=${h.type}`); };
  const full = () => { setOpen(false); go(`find?q=${encodeURIComponent(q.trim())}`); };
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setOpen(true); setHi((hi + 1) % Math.max(items.length, 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setHi((hi - 1 + items.length) % Math.max(items.length, 1)); }
    else if (e.key === 'Enter') { e.preventDefault(); if (hi >= 0 && items[hi]) pick(items[hi]); else if (q.trim()) full(); }
    else if (e.key === 'Escape') setOpen(false);
  };
  let n = -1;
  return (
    <div className="searchbox" ref={box} role="search">
      <input type="search" role="combobox" aria-expanded={open && !!res} aria-controls={id} aria-autocomplete="list" aria-label="Search signatures, keys and verifiers"
        placeholder="Find a signature or key: file name, service, person, hash, key label…" value={q}
        onChange={(e) => { setQ(e.target.value); setOpen(true); setHi(-1); }} onFocus={() => setOpen(true)} onKeyDown={onKey} />
      {open && res && q.trim().length >= 2 && (
        <div className="suggest" id={id} role="listbox">
          {items.length === 0 && <p className="muted pad">{res.hint || 'No matches.'}</p>}
          {['signature', 'key', 'verifier'].map((type) => {
            const list = items.filter((x) => x.type === type);
            if (!list.length) return null;
            return (
              <div key={type}>
                <div className="sg-head">{LABEL[type]}{type === 'signature' && res.signature_total > list.length ? ` (${res.signature_total} in all)` : ''}</div>
                {list.map((h) => { n += 1; const idx = n; return (
                  <div key={h.id} role="option" aria-selected={hi === idx} className={`sg ${hi === idx ? 'on' : ''}`} onMouseEnter={() => setHi(idx)} onMouseDown={(e) => { e.preventDefault(); pick(h); }}>
                    <span aria-hidden="true">{ICON[type]}</span><span><b>{h.title}</b><br /><small className="muted">{h.subtitle}{h.time ? ` · ${fmtTime(h.time)}` : ''}</small></span>
                  </div>); })}
              </div>);
          })}
          <button type="button" className="sg-all" onMouseDown={(e) => { e.preventDefault(); full(); }}>See all results, filter by date →</button>
        </div>
      )}
    </div>
  );
}
