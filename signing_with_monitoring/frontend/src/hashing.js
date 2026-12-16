// Streaming hashing in the browser: constant memory, so multi-GB files are fine.
// Web Crypto's digest() is one-shot (needs the whole file in RAM), so we use incremental hashers:
//   - hash-wasm (WebAssembly): SHA-256/384/512, SHA3-256/384/512  -> ~150-350 MB/s
//   - @noble/hashes (pure JS): SHA-512/256, SHAKE128/256           -> ~10-20 MB/s  (slow! see SLOW)
import { createSHA256, createSHA384, createSHA512, createSHA3 } from 'hash-wasm';
import { sha512_256 } from '@noble/hashes/sha2';
import { shake128, shake256 } from '@noble/hashes/sha3';

const wasm = (f) => async () => { const h = await f(); h.init(); return { update: (u) => h.update(u), digest: () => h.digest('binary') }; };
const js = (f) => async () => { const h = f(); return { update: (u) => h.update(u), digest: () => h.digest() }; };

const make = {
  SHA2_256: wasm(() => createSHA256()),
  SHA2_384: wasm(() => createSHA384()),
  SHA2_512: wasm(() => createSHA512()),
  SHA3_256: wasm(() => createSHA3(256)),
  SHA3_384: wasm(() => createSHA3(384)),
  SHA3_512: wasm(() => createSHA3(512)),
  SHA2_512_256: js(() => sha512_256.create()),
  // HashML-DSA: SHAKE128 -> 256-bit output, SHAKE256 -> 512-bit output
  SHAKE128: js(() => shake128.create({ dkLen: 32 })),
  SHAKE256: js(() => shake256.create({ dkLen: 64 })),
};

/** Algorithms that run as pure JS in the browser: fine for small files, painful for GBs. */
export const SLOW = new Set(['SHA2_512_256', 'SHAKE128', 'SHAKE256']);

const CHUNK = 8 * 1024 * 1024;

/** Hash a File/Blob incrementally. onProgress({done,total,mbps}). Supports AbortSignal. */
export async function hashBlob(blob, alg, onProgress, signal) {
  const h = await make[alg]();
  const t0 = performance.now();
  let off = 0;
  while (off < blob.size) {
    if (signal?.aborted) throw new DOMException('Hashing cancelled', 'AbortError');
    const buf = new Uint8Array(await blob.slice(off, off + CHUNK).arrayBuffer());
    h.update(buf);
    off += buf.length;
    onProgress?.({ done: off, total: blob.size, mbps: off / 1e6 / Math.max((performance.now() - t0) / 1000, 0.001) });
  }
  return h.digest();
}

export async function hashBytes(bytes, alg) {
  const h = await make[alg]();
  h.update(bytes);
  return h.digest();
}
