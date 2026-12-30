import { maxRequestBytes, parseAddCheckpointRequest } from './add-checkpoint.mjs';
import { types as utilTypes } from 'node:util';
import { admitMlDsa44PublicKey, admitMlDsa87PublicKey, isMlDsa44Key, mlDsa87KeyID, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { mlDsa44C2spKeyID } from './c2sp-key-id.mjs';
import { c2spNameBytes } from './name.mjs';
import { isAbortSignal } from './signal.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const maxResponseBytes = 65536;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Shared with witness-collect.mjs; not a public entry point.
export function addCheckpointEndpoint(prefix) {
  if (typeof prefix !== 'string') throw failure('ADD_CHECKPOINT_HTTP_URL');
  let url;
  try { url = new URL(prefix); } catch { throw failure('ADD_CHECKPOINT_HTTP_URL'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.href.includes('?') || url.href.includes('#'))
    throw failure('ADD_CHECKPOINT_HTTP_URL');
  url.pathname += (url.pathname.endsWith('/') ? '' : '/') + 'add-checkpoint';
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
      throw failure('ADD_CHECKPOINT_HTTP_BODY_LIMIT');
    }
    chunks.push(Buffer.from(value));
  }
  try { return strictUtf8.decode(Buffer.concat(chunks, total)); } catch { throw failure('ADD_CHECKPOINT_RESPONSE'); }
}

// Shared with witness-collect.mjs; not a public entry point. Admits one witness key
// and returns what selects and verifies its response line.
export function admitResponseKey(name, publicKey) {
  if (c2spNameBytes(name) === null) throw failure('SUBTREE_NAME');
  const mlDsa44 = isMlDsa44Key(publicKey);
  const verificationKey = mlDsa44 ? admitMlDsa44PublicKey(publicKey)
    : utilTypes.isKeyObject(publicKey) ? admitMlDsa87PublicKey(publicKey) : undefined;
  const hint = mlDsa44 ? mlDsa44C2spKeyID(name, verificationKey) : mlDsa87KeyID(name, verificationKey ?? publicKey);
  return { name, hint, verificationKey, verifyWitness: mlDsa44 ? verifyMlDsa44Cosignature : verifyCosignature };
}

// Shared with witness-collect.mjs; not a public entry point. Returns the body of a
// 200 response, or the recorded size of a 409 response.
export async function sendAddCheckpoint(target, requestText, signal) {
  const body = Buffer.from(requestText, 'utf8');
  if (body.length > maxRequestBytes) throw failure('ADD_CHECKPOINT_REQUEST');
  const response = await fetch(target, { method: 'POST', body, redirect: 'manual', signal });
  if (response.status === 409) {
    const type = (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
    const body = await boundedText(response);
    const match = /^(0|[1-9][0-9]{0,19})\n$/.exec(body);
    if (type !== 'text/x.tlog.size' || !match || BigInt(match[1]) > 0xffffffffffffffffn) throw failure('ADD_CHECKPOINT_CONFLICT_BODY');
    return { status: 409, latestSize: BigInt(match[1]) };
  }
  if (response.status !== 200) {
    try { await response.body?.cancel(); } catch { /* retain the status error */ }
    throw failure('ADD_CHECKPOINT_HTTP_STATUS', { status: response.status });
  }
  return { status: 200, body: await boundedText(response) };
}

// Shared with witness-collect.mjs; not a public entry point. Returns the verified
// line of one admitted key. Lines of other keys are ignored, also malformed ones.
export function responseLine(body, checkpoint, { name, hint, verificationKey, verifyWitness }, { at, maxFutureSkew }) {
  if (!body.endsWith('\n') || body.includes('\r')) throw failure('ADD_CHECKPOINT_RESPONSE');
  // Signatures from other keys are ignored, so only a line whose name and key ID
  // match the admitted witness is validated.
  let selected;
  for (const line of body.slice(0, -1).split('\n')) {
    const match = /^— ([^ ]+) (\S+)$/u.exec(line);
    if (!match || match[1] !== name || !/^[A-Za-z0-9+/]{6}/.test(match[2])) continue;
    if (!Buffer.from(match[2].slice(0, 6), 'base64').equals(hint)) continue;
    const payload = Buffer.from(match[2], 'base64');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(match[2]) || payload.toString('base64') !== match[2] || payload.length <= 12)
      throw failure('ADD_CHECKPOINT_RESPONSE');
    if (selected) throw failure('ADD_CHECKPOINT_RESPONSE');
    selected = { line: line + '\n', payload };
  }
  if (!selected) throw failure('ADD_CHECKPOINT_RESPONSE');
  const timestamp = selected.payload.readBigUInt64BE(4);
  // A zero timestamp makes the signed bytes those of a [0, size) subtree cosignature.
  if (timestamp === 0n) throw failure('CHECKPOINT_TIMESTAMP_ZERO');
  if (timestamp > BigInt(at) + BigInt(maxFutureSkew)) throw failure('ADD_CHECKPOINT_RESPONSE_TIME');
  const signature = Buffer.from(selected.payload.subarray(12));
  const context = { name, origin: checkpoint.origin, start: 0n, end: checkpoint.size, root: checkpoint.root, timestamp };
  if (!verifyWitness(context, signature, verificationKey)) throw failure('ADD_CHECKPOINT_SIGNATURE');
  return { status: 200, line: selected.line, timestamp, signature };
}

// Sends one add-checkpoint request to an admitted experimental ML-DSA-87
// witness, or to an external ML-DSA-44 witness found by its C2SP 0x06 key ID.
// Returns the verified cosignature line on 200 and the witness's recorded size
// on 409; any other status is an error.
export async function postAddCheckpoint(prefix, requestText, witness, { signal } = {}) {
  const target = addCheckpointEndpoint(prefix);
  const { name, publicKey, at, maxFutureSkew = 30 } = witness ?? {};
  if (!Number.isSafeInteger(at) || at < 0 || !Number.isSafeInteger(maxFutureSkew) || maxFutureSkew < 0)
    throw failure('ADD_CHECKPOINT_TIME');
  const { oldSize, proof, checkpoint } = parseAddCheckpointRequest(requestText);
  if (oldSize > checkpoint.size || (oldSize === 0n && proof.length !== 0))
    throw failure('ADD_CHECKPOINT_REQUEST');
  const key = admitResponseKey(name, publicKey);
  // `fetch` takes null as no signal.
  if (signal !== undefined && signal !== null && !isAbortSignal(signal)) throw failure('ADD_CHECKPOINT_SIGNAL');
  const response = await sendAddCheckpoint(target, requestText, signal);
  return response.status === 409 ? response : responseLine(response.body, checkpoint, key, { at, maxFutureSkew });
}
