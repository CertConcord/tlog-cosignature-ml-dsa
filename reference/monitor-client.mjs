import { createHash } from 'node:crypto';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { admitMlDsa44PublicKey, admitMlDsa87PublicKey, isMlDsa44Key, mlDsa87KeyID, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { mlDsa44C2spKeyID } from './c2sp-key-id.mjs';
import { maxMonitorCheckpointBytes, parseMonitorCheckpointEnvelope } from './transport.mjs';
import { c2spNameBytes } from './name.mjs';
import { isAbortSignal } from './signal.mjs';
import { rejectWitnessAsLogKey, snapshotLogKeys } from './log-keys.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// The exports other than getMonitorCheckpoint are for witness-views.mjs only; they are not
// public entry points.
export function monitorEndpoint(prefix, origin) {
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

// The code of a failed read. The error can be the abort reason of the caller, so a code like
// those of this file says nothing about the answer. An object as the code is left out, because it
// can give another text each time.
function codeOfRead(error) {
  try {
    const { code } = error;
    return typeof code === 'number' || typeof code === 'string' && !code.startsWith('MONITOR_') ? code : undefined;
  } catch { return undefined; }
}

async function boundedText(response) {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let total = 0;
  for (;;) {
    let part;
    try { part = await reader.read(); } catch (error) { throw Object.assign(new Error('read'), { code: codeOfRead(error) }); }
    const { value, done } = part;
    if (done) break;
    total += value.byteLength;
    if (total > maxMonitorCheckpointBytes) {
      try { await reader.cancel(); } catch { /* retain the size error */ }
      throw failure('MONITOR_HTTP_BODY_LIMIT');
    }
    chunks.push(Buffer.from(value));
  }
  try { return strictUtf8.decode(Buffer.concat(chunks, total)); } catch { throw failure('MONITOR_RESPONSE'); }
}

// Returns the response text, or null for a 404.
export async function fetchMonitorNote(target, signal) {
  const response = await fetch(target, { method: 'GET', redirect: 'manual', signal });
  if (response.status === 200) {
    try { return await boundedText(response); } catch (error) { throw failure('MONITOR_RESPONSE', { cause: error.code }); }
  }
  try { await response.body?.cancel(); } catch { /* retain the status */ }
  if (response.status === 404) return null;
  throw failure('MONITOR_HTTP_STATUS', { status: response.status });
}

// Requires one valid line of the witness key within the time limits and returns its timestamp.
export function checkWitnessLine({ origin, size, root, signatures }, { name, keyID, publicKey }, { at, maxFutureSkew, maxAge }) {
  const own = signatures.filter(item => item.name === name && item.keyID.equals(keyID));
  if (own.length !== 1 || own[0].signature.length <= 8) throw failure('MONITOR_WITNESS_SIGNATURE');
  const timestamp = own[0].signature.readBigUInt64BE(0);
  if (timestamp === 0n || timestamp > BigInt(at) + BigInt(maxFutureSkew)) throw failure('MONITOR_WITNESS_TIME');
  // A witness should not delay updating its monitor checkpoint by more than an hour.
  if (maxAge !== undefined && BigInt(at) - timestamp > BigInt(maxAge)) throw failure('MONITOR_STALE');
  const verifyWitness = isMlDsa44Key(publicKey) ? verifyMlDsa44Cosignature : verifyCosignature;
  if (!verifyWitness({ name, origin, start: 0n, end: size, root, timestamp }, own[0].signature.subarray(8), publicKey)) throw failure('MONITOR_WITNESS_SIGNATURE');
  return timestamp;
}

// Fetches a witness's monitor checkpoint for an origin and returns it only when
// an admitted log key and the admitted witness key both verify. The witness key
// is the experimental ML-DSA-87 key, or an external ML-DSA-44 witness key found
// by its C2SP 0x06 key ID. A 404 means the witness never cosigned that log.
export async function getMonitorCheckpoint(prefix, origin, witness, logKeys, { signal } = {}) {
  const target = monitorEndpoint(prefix, origin);
  const { name, publicKey, at, maxFutureSkew = 30, maxAge } = witness ?? {};
  if (!Number.isSafeInteger(at) || at < 0 || !Number.isSafeInteger(maxFutureSkew) || maxFutureSkew < 0)
    throw failure('MONITOR_TIME');
  if (maxAge !== undefined && (!Number.isSafeInteger(maxAge) || maxAge < 0)) throw failure('MONITOR_TIME');
  const admittedLogKeys = snapshotLogKeys(logKeys, 'MONITOR_POLICY');
  if (c2spNameBytes(name) === null) throw failure('SUBTREE_NAME');
  const mlDsa44 = isMlDsa44Key(publicKey);
  const admittedWitnessKey = mlDsa44 ? admitMlDsa44PublicKey(publicKey) : admitMlDsa87PublicKey(publicKey);
  rejectWitnessAsLogKey(admittedLogKeys, admittedWitnessKey, 'MONITOR_POLICY');
  const keyID = mlDsa44 ? mlDsa44C2spKeyID(name, admittedWitnessKey) : mlDsa87KeyID(name, admittedWitnessKey);
  // `fetch` takes null as no signal.
  if (signal !== undefined && signal !== null && !isAbortSignal(signal)) throw failure('MONITOR_SIGNAL');
  const note = await fetchMonitorNote(target, signal);
  if (note === null) return { status: 404 };
  let checkpoint;
  try { checkpoint = parseMonitorCheckpointEnvelope(note); } catch (error) {
    throw failure('MONITOR_RESPONSE', { cause: error.code });
  }
  if (checkpoint.origin !== origin) throw failure('MONITOR_ORIGIN');
  if (logSignatureStatus(checkpoint, admittedLogKeys, { at, maxFutureSkew }).status !== 'verified') throw failure('MONITOR_LOG_SIGNATURE');
  const timestamp = checkWitnessLine(checkpoint, { name, keyID, publicKey: admittedWitnessKey }, { at, maxFutureSkew, maxAge });
  return { status: 200, size: checkpoint.size, root: Buffer.from(checkpoint.root), timestamp, note: checkpoint.note };
}
