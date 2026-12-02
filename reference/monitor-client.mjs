import { createHash } from 'node:crypto';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { mlDsa87KeyID, snapshotEd25519LogKey, verifyCosignature } from './extension.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';
import { c2spNameBytes } from './name.mjs';
import { types as utilTypes } from 'node:util';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const maxResponseBytes = 1048576;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function snapshotLogKeys(logKeys) {
  try {
    if (!Array.isArray(logKeys) || utilTypes.isProxy(logKeys)) throw failure('MONITOR_POLICY');
    const count = logKeys.length;
    if (count === 0) throw failure('MONITOR_POLICY');
    const keys = [];
    for (let index = 0; index < count; index++) {
      const entry = logKeys[index];
      if (!entry || typeof entry !== 'object' || utilTypes.isProxy(entry)) throw failure('MONITOR_POLICY');
      const name = entry.name;
      const publicKey = entry.publicKey;
      if (typeof name !== 'string') throw failure('MONITOR_POLICY');
      keys.push(Object.freeze({ name, publicKey: snapshotEd25519LogKey(publicKey) }));
    }
    return Object.freeze(keys);
  } catch { throw failure('MONITOR_POLICY'); }
}

function endpoint(prefix, origin) {
  if (typeof prefix !== 'string') throw failure('MONITOR_HTTP_URL');
  const originBytes = c2spNameBytes(origin);
  if (originBytes === null) throw failure('MONITOR_HTTP_URL');
  let url;
  try { url = new URL(prefix); } catch { throw failure('MONITOR_HTTP_URL'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.href.includes('?') || url.href.includes('#'))
    throw failure('MONITOR_HTTP_URL');
  const hash = createHash('sha256').update(originBytes).digest('hex');
  url.pathname += (url.pathname.endsWith('/') ? '' : '/') + `${hash}/checkpoint`;
  return url.href;
}

async function boundedText(response) {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxResponseBytes) {
      try { await reader.cancel(); } catch { /* retain the size error */ }
      throw failure('MONITOR_HTTP_BODY_LIMIT');
    }
    chunks.push(Buffer.from(value));
  }
  try { return strictUtf8.decode(Buffer.concat(chunks, total)); } catch { throw failure('MONITOR_RESPONSE'); }
}

// Fetches a witness's monitor checkpoint for an origin and returns it only when
// an admitted log key and the admitted experimental ML-DSA-87 witness key both
// verify. A 404 means the witness never cosigned that log.
export async function getMonitorCheckpoint(prefix, origin, witness, logKeys, { signal } = {}) {
  const target = endpoint(prefix, origin);
  const { name, publicKey, at, maxFutureSkew = 30, maxAge } = witness ?? {};
  if (!Number.isSafeInteger(at) || at < 0 || !Number.isSafeInteger(maxFutureSkew) || maxFutureSkew < 0)
    throw failure('MONITOR_TIME');
  if (maxAge !== undefined && (!Number.isSafeInteger(maxAge) || maxAge < 0)) throw failure('MONITOR_TIME');
  const admittedLogKeys = snapshotLogKeys(logKeys);
  const hint = mlDsa87KeyID(name, publicKey);
  const response = await fetch(target, { method: 'GET', redirect: 'manual', signal });
  if (response.status === 404) {
    try { await response.body?.cancel(); } catch { /* retain the status */ }
    return { status: 404 };
  }
  if (response.status !== 200) {
    try { await response.body?.cancel(); } catch { /* retain the status error */ }
    throw failure('MONITOR_HTTP_STATUS', { status: response.status });
  }
  let checkpoint;
  try { checkpoint = parseMonitorCheckpointEnvelope(await boundedText(response)); } catch (error) {
    throw failure('MONITOR_RESPONSE', { cause: error.code });
  }
  if (checkpoint.origin !== origin) throw failure('MONITOR_ORIGIN');
  if (logSignatureStatus(checkpoint, admittedLogKeys).status !== 'verified') throw failure('MONITOR_LOG_SIGNATURE');
  const own = checkpoint.signatures.filter(item => item.name === name && item.keyID.equals(hint));
  if (own.length !== 1 || own[0].signature.length <= 8) throw failure('MONITOR_WITNESS_SIGNATURE');
  const timestamp = own[0].signature.readBigUInt64BE(0);
  if (timestamp === 0n || timestamp > BigInt(at) + BigInt(maxFutureSkew)) throw failure('MONITOR_WITNESS_TIME');
  // A witness should not delay updating its monitor checkpoint by more than an hour.
  if (maxAge !== undefined && BigInt(at) - timestamp > BigInt(maxAge)) throw failure('MONITOR_STALE');
  const context = { name, origin, start: 0n, end: checkpoint.size, root: checkpoint.root, timestamp };
  if (!verifyCosignature(context, own[0].signature.subarray(8), publicKey)) throw failure('MONITOR_WITNESS_SIGNATURE');
  return { status: 200, size: checkpoint.size, root: Buffer.from(checkpoint.root), timestamp, note: checkpoint.note };
}
