import { createHash, verify } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { maxConsistencyProofHashes, verifyConsistency } from './consistency.mjs';
import { admitMlDsa44PublicKey, admitMlDsa87PublicKey, isMlDsa44Key, isSmallOrder, mlDsa87KeyID, subtreeInput, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { c2spNameBytes } from './name.mjs';
import { syncValue } from './sync-value.mjs';
import { maxMonitorCheckpointBytes, maxMonitorSignatures, parseCheckpointEnvelope } from './transport.mjs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { rejectWitnessAsLogKey, snapshotLogKeys } from './log-keys.mjs';

const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const empty = status => ({ status, body: '' });
export const maxRequestBytes = 1048576;
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const nativeSet = Uint8Array.prototype.set;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
// Keep the canonical empty root outside the publicly mutable consistency export.
const canonicalEmptyRoot = createHash('sha256').digest();

function stateRoot(state, size) {
  if (size === 0n) {
    const root = Buffer.alloc(32);
    Reflect.apply(nativeSet, root, [canonicalEmptyRoot]);
    return root;
  }
  try {
    const value = state.root;
    requireValue(!utilTypes.isProxy(value) && Buffer.isBuffer(value) && utilTypes.isUint8Array(value) &&
      Reflect.apply(nativeByteLength, value, []) === 32, 'ADD_CHECKPOINT_POLICY');
    const backing = Reflect.apply(nativeBuffer, value, []);
    const offset = Reflect.apply(nativeByteOffset, value, []);
    const admitted = new NativeUint8Array(backing, offset, 32);
    const root = Buffer.alloc(32);
    Reflect.apply(nativeSet, root, [admitted]);
    return root;
  } catch {
    throw failure('ADD_CHECKPOINT_POLICY');
  }
}

function decimal(text) {
  requireValue(typeof text === 'string' && text.length <= 20 && /^(0|[1-9][0-9]*)$/.test(text), 'ADD_CHECKPOINT_OLD_SIZE');
  const value = BigInt(text);
  requireValue(value <= 0xffffffffffffffffn, 'ADD_CHECKPOINT_OLD_SIZE');
  return value;
}

function hashLine(line) {
  requireValue(/^[A-Za-z0-9+/]{43}=$/.test(line), 'ADD_CHECKPOINT_PROOF');
  const bytes = Buffer.from(line, 'base64');
  requireValue(bytes.length === 32 && bytes.toString('base64') === line, 'ADD_CHECKPOINT_PROOF');
  return bytes;
}

// Parses a tlog-witness add-checkpoint request body: an old size line, at most
// 63 consistency proof lines, an empty line and a checkpoint.
export function parseAddCheckpointRequest(text) {
  requireValue(typeof text === 'string' && Buffer.byteLength(text) <= maxRequestBytes && !text.includes('\r'), 'ADD_CHECKPOINT_REQUEST');
  const cut = text.indexOf('\n\n');
  requireValue(cut > 0 && cut <= 21 + 4 + maxConsistencyProofHashes * 45, 'ADD_CHECKPOINT_REQUEST');
  const lines = text.slice(0, cut).split('\n');
  requireValue(lines.length <= 1 + maxConsistencyProofHashes, 'ADD_CHECKPOINT_PROOF');
  const first = /^old (.+)$/.exec(lines.shift());
  requireValue(first, 'ADD_CHECKPOINT_OLD_SIZE');
  const oldSize = decimal(first[1]);
  const proof = lines.map(hashLine);
  const checkpoint = parseCheckpointEnvelope(text.slice(cut + 2));
  return { oldSize, proof, checkpoint };
}

const rawEd25519 = publicKey => publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
export function ed25519KeyID(name, publicKey) {
  const raw = rawEd25519(publicKey);
  return createHash('sha256').update(Buffer.concat([Buffer.from(name + '\n', 'utf8'), Buffer.from([0x01]), raw])).digest().subarray(0, 4);
}

// Log signatures: a line whose name and key ID match an admitted log key must
// verify; other lines are ignored. An Ed25519 log signature covers the note text. It is
// invalid if its R has small order, and a key of small order is refused, because Node
// versions differ on both. The caller can give a key that was not admitted before.
// An ML-DSA-87 log signature is the log's own timestamped checkpoint cosignature
// over CosignedSubtree [0, size) with the key name as cosigner name. It does not
// cover extension lines, so a verified one is not counted when the checkpoint
// carries any; an invalid one still rejects the whole note.
export function logSignatureStatus(checkpoint, logKeys, { at, maxFutureSkew = 30 } = {}) {
  const text = Buffer.from(checkpoint.body, 'utf8');
  const hasExtensions = checkpoint.body.split('\n').length > 4;
  const lines = [];
  const retained = new Set();
  for (const key of logKeys) {
    requireValue(key && typeof key.name === 'string', 'ADD_CHECKPOINT_POLICY');
    const algorithm = key.publicKey?.asymmetricKeyType;
    const mlDsa87 = algorithm === 'ml-dsa-87', mlDsa44 = algorithm === 'ml-dsa-44';
    requireValue(mlDsa87 || mlDsa44 || algorithm === 'ed25519', 'ADD_CHECKPOINT_POLICY');
    if (mlDsa87 || mlDsa44) requireValue(Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0, 'ADD_CHECKPOINT_POLICY');
    let id;
    try {
      id = mlDsa87 ? mlDsa87C2spKeyID(key.name, key.publicKey)
        : mlDsa44 ? mlDsa44C2spKeyID(key.name, key.publicKey) : ed25519KeyID(key.name, key.publicKey);
      if (algorithm === 'ed25519' && isSmallOrder(rawEd25519(key.publicKey))) throw failure('ADD_CHECKPOINT_POLICY');
    }
    catch { throw failure('ADD_CHECKPOINT_POLICY'); }
    // The key ID, signature length and verifier all follow the admitted parameter set.
    const signatureLength = mlDsa87 ? 4627 : 2420;
    const verifyMlDsa = mlDsa87 ? verifyCosignature : verifyMlDsa44Cosignature;
    for (const signature of checkpoint.signatures) {
      if (signature.name !== key.name || !signature.keyID.equals(id)) continue;
      if (mlDsa87 || mlDsa44) {
        if (signature.signature.length !== 8 + signatureLength) return { status: 'invalid', lines: [] };
        const timestamp = signature.signature.readBigUInt64BE(0);
        if (timestamp === 0n || timestamp > BigInt(at) + BigInt(maxFutureSkew) ||
            !verifyMlDsa({ name: key.name, origin: checkpoint.origin, start: 0n, end: checkpoint.size,
              root: checkpoint.root, timestamp }, Buffer.from(signature.signature.subarray(8)), key.publicKey))
          return { status: 'invalid', lines: [] };
        if (hasExtensions) continue;
      } else if (signature.signature.length !== 64 || isSmallOrder(signature.signature.subarray(0, 32)) ||
          !verify(null, text, key.publicKey, signature.signature)) return { status: 'invalid', lines: [] };
      const line = `\u2014 ${signature.name} ${Buffer.concat([signature.keyID, signature.signature]).toString('base64')}\n`;
      if (!retained.has(line)) { retained.add(line); lines.push(line); }
    }
  }
  return { status: lines.length > 0 ? 'verified' : 'none', lines };
}

const spki = key => key.export({ type: 'spki', format: 'der' });

// The key that this witness name used before `publicKey`, with its own signer. It
// is an ML-DSA-44 or ML-DSA-87 key. A reader selects a line by name and key ID, so
// the two IDs must differ. Exported for witness-restore.mjs only.
export function admitPreviousKey(name, publicKey, previousKey) {
  try {
    requireValue(previousKey !== null && typeof previousKey === 'object' && !utilTypes.isProxy(previousKey), 'ADD_CHECKPOINT_POLICY');
    const { publicKey: candidate, sign } = previousKey;
    requireValue(typeof sign === 'function', 'ADD_CHECKPOINT_POLICY');
    const mlDsa44 = isMlDsa44Key(candidate);
    const previous = mlDsa44 ? admitMlDsa44PublicKey(candidate) : admitMlDsa87PublicKey(candidate);
    const current = admitMlDsa87PublicKey(publicKey);
    const keyID = mlDsa44 ? mlDsa44C2spKeyID(name, previous) : mlDsa87KeyID(name, previous);
    requireValue(!spki(previous).equals(spki(current)) && !keyID.equals(mlDsa87KeyID(name, current)), 'ADD_CHECKPOINT_POLICY');
    return Object.freeze({ publicKey: previous, sign, keyID, signatureLength: mlDsa44 ? 2420 : 4627,
      verify: mlDsa44 ? verifyMlDsa44Cosignature : verifyCosignature });
  } catch { throw failure('ADD_CHECKPOINT_POLICY'); }
}

const lineBytes = (name, signatureLength) => Buffer.byteLength(`\u2014 ${name} \n`) + 4 * Math.ceil((12 + signatureLength) / 3);

// Verifies what one signer returned and gives its checkpoint cosignature line. Exported
// for add-checkpoint-commit.mjs and tlog-commit.mjs only; not a public entry point.
export function cosignatureLine(context, signed, { publicKey, keyID, signatureLength, verify: verifySignature }) {
  let signature;
  try {
    requireValue(!utilTypes.isProxy(signed) && Buffer.isBuffer(signed) && utilTypes.isUint8Array(signed) &&
      Reflect.apply(nativeByteLength, signed, []) === signatureLength, 'ADD_CHECKPOINT_SIGNER_SIGNATURE');
    const backing = Reflect.apply(nativeBuffer, signed, []);
    const offset = Reflect.apply(nativeByteOffset, signed, []);
    const admitted = new NativeUint8Array(backing, offset, signatureLength);
    signature = Buffer.alloc(signatureLength);
    Reflect.apply(nativeSet, signature, [admitted]);
  } catch {
    throw failure('ADD_CHECKPOINT_SIGNER_SIGNATURE');
  }
  if (!verifySignature(context, signature, publicKey)) throw failure('ADD_CHECKPOINT_SIGNER_SIGNATURE');
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(context.timestamp);
  return `— ${context.name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n`;
}

// A synchronous, stateless add-checkpoint exchange for an experimental
// ML-DSA-87 witness. The caller owns origin admission, the latest cosigned
// state, witness key custody and the HTTP server. A 200 result is a candidate:
// the caller atomically compares origin, previousSize, previousRoot and
// previousTimestamp, persists the new record, then releases the response. A
// failed compare discards both. While the witness changes its key, the optional
// `previousKey: { publicKey, sign }` adds the cosignature of the old key. The
// response then has both lines or the call fails, and there is one record.
export function processAddCheckpointBytes(requestBytes, settings) {
  return withRequestText(requestBytes, settings, processAddCheckpoint, empty);
}

// Decodes the request octets and runs `next` with the text and the captured settings.
function withRequestText(requestBytes, settings, next, refuse) {
  const { name, publicKey, at, logKeys, latest, sign, previousKey } = settings ?? {};
  if (typeof logKeys !== 'function' || typeof latest !== 'function' ||
      typeof sign !== 'function' || !Number.isSafeInteger(at) || at <= 0)
    throw failure('ADD_CHECKPOINT_POLICY');
  if (utilTypes.isProxy(requestBytes) || !utilTypes.isUint8Array(requestBytes))
    throw failure('ADD_CHECKPOINT_REQUEST_BYTES');
  const length = Reflect.apply(nativeByteLength, requestBytes, []);
  if (length > maxRequestBytes) return refuse(400);
  let requestText;
  try {
    const backing = Reflect.apply(nativeBuffer, requestBytes, []);
    const offset = Reflect.apply(nativeByteOffset, requestBytes, []);
    requestText = strictUtf8.decode(new NativeUint8Array(backing, offset, length));
  }
  catch (error) {
    if (error instanceof TypeError || error instanceof RangeError) return refuse(400);
    throw error;
  }
  return next(requestText, { name, publicKey, at, logKeys, latest, sign, previousKey });
}

export function processAddCheckpoint(requestText, settings) {
  const { answer, candidate } = prepareAddCheckpoint(requestText, settings);
  if (answer) return answer;
  const { context, signers, retained, record } = candidate;
  let body = '';
  for (const signer of signers) {
    const { sign, input } = signer;
    body += cosignatureLine(context, syncValue(sign(input)), signer);
  }
  return { status: 200, body, record: { ...record, monitorNote: retained + body } };
}

// All steps before the first signature: `answer` is a final result without a signature, and
// `candidate` has the inputs of the signers. Exported for add-checkpoint-commit.mjs only;
// not a public entry point.
export const prepareAddCheckpointBytes = (requestBytes, settings) =>
  withRequestText(requestBytes, settings, prepareAddCheckpoint, status => ({ answer: empty(status) }));

function prepareAddCheckpoint(requestText, settings) {
  const refuse = status => ({ answer: empty(status) });
  const { name, publicKey, at, logKeys, latest, sign, previousKey } = settings ?? {};
  requireValue(typeof logKeys === 'function' && typeof latest === 'function' && typeof sign === 'function', 'ADD_CHECKPOINT_POLICY');
  // A checkpoint cosignature carries the current time; zero denotes an arbitrary subtree.
  requireValue(Number.isSafeInteger(at) && at > 0, 'ADD_CHECKPOINT_POLICY');
  const previous = previousKey === undefined ? null : admitPreviousKey(name, publicKey, previousKey);
  let request;
  try {
    request = parseAddCheckpointRequest(requestText);
  } catch (error) {
    if (typeof error?.code === 'string') return refuse(400);
    throw error;
  }
  const { oldSize, proof, checkpoint } = request;
  const keys = syncValue(logKeys(checkpoint.origin));
  if (keys === null) return refuse(404);
  const admittedLogKeys = snapshotLogKeys(keys, 'ADD_CHECKPOINT_POLICY');
  if (admittedLogKeys.some(key => key.algorithm === 'ml-dsa-87'))
    rejectWitnessAsLogKey(admittedLogKeys, admitMlDsa87PublicKey(publicKey), 'ADD_CHECKPOINT_POLICY');
  if (previous) rejectWitnessAsLogKey(admittedLogKeys, previous.publicKey, 'ADD_CHECKPOINT_POLICY');
  const logStatus = logSignatureStatus(checkpoint, admittedLogKeys, { at });
  if (logStatus.status !== 'verified') return refuse(403);
  if (oldSize > checkpoint.size) return refuse(400);
  const state = syncValue(latest(checkpoint.origin));
  const stateSize = state?.size;
  requireValue(state && typeof stateSize === 'bigint' && stateSize >= 0n && stateSize <= 0xffffffffffffffffn,
    'ADD_CHECKPOINT_POLICY');
  // The time of the latest checkpoint cosignature; zero only before the first one.
  const stateTimestamp = state.timestamp;
  requireValue(typeof stateTimestamp === 'bigint' && stateTimestamp >= 0n && stateTimestamp <= 0xffffffffffffffffn &&
    (stateTimestamp > 0n || stateSize === 0n), 'ADD_CHECKPOINT_POLICY');
  const oldRoot = stateRoot(state, stateSize);
  if (oldSize !== stateSize) return { answer: { status: 409, body: `${stateSize}\n`, contentType: 'text/x.tlog.size' } };
  if (checkpoint.size === 0n && !checkpoint.root.equals(canonicalEmptyRoot)) return refuse(422);
  if (!verifyConsistency(oldSize, checkpoint.size, oldRoot, checkpoint.root, proof)) return refuse(422);

  const timestamp = BigInt(at);
  // A checkpoint cosignature states the largest tree observed as of its time, so
  // a later one never carries an earlier time. This is a witness clock fault.
  requireValue(timestamp >= stateTimestamp, 'ADD_CHECKPOINT_CLOCK');
  const context = { name, origin: checkpoint.origin, start: 0n, end: checkpoint.size, root: checkpoint.root, timestamp };
  const input = subtreeInput(context);
  const admittedWitnessKey = admitMlDsa87PublicKey(publicKey);
  const witnessKeyID = mlDsa87KeyID(name, admittedWitnessKey);
  // The monitor checkpoint keeps the verified log signatures and the returned cosignatures.
  const retained = `${checkpoint.body}\n${logStatus.lines.join('')}`;
  // One witness line always fits the monitor limits; a second one may not.
  if (previous && (logStatus.lines.length + 2 > maxMonitorSignatures ||
      Buffer.byteLength(retained) + lineBytes(name, 4627) + lineBytes(name, previous.signatureLength) > maxMonitorCheckpointBytes))
    return refuse(400);
  const signers = [{ input, publicKey: admittedWitnessKey, sign, keyID: witnessKeyID, signatureLength: 4627, verify: verifyCosignature }];
  // The second signer gets its own copy of the signed bytes.
  if (previous) signers.push({ ...previous, input: subtreeInput(context) });
  return { candidate: { context, signers, retained, record: { origin: checkpoint.origin, previousSize: stateSize,
    previousRoot: oldRoot, previousTimestamp: stateTimestamp, size: checkpoint.size,
    root: Buffer.from(checkpoint.root), timestamp } } };
}

// Path of the tlog-witness monitor checkpoint for an origin, relative to the monitoring prefix.
export function monitorPath(origin) {
  const bytes = c2spNameBytes(origin);
  requireValue(bytes !== null, 'MONITOR_ORIGIN');
  return `${createHash('sha256').update(bytes).digest('hex')}/checkpoint`;
}

// A stateless GET <monitoring prefix>/<origin hash>/checkpoint exchange. `lookup`
// returns the stored `record.monitorNote` for a lowercase hex origin hash, or null
// when the witness never cosigned that log.
export function processMonitorCheckpoint(path, lookup) {
  requireValue(typeof lookup === 'function', 'MONITOR_POLICY');
  const match = typeof path === 'string' ? /^([0-9a-f]{64})\/checkpoint$/.exec(path) : null;
  if (!match) return empty(404);
  const note = syncValue(lookup(match[1]));
  if (note === null) return empty(404);
  requireValue(typeof note === 'string' && note.endsWith('\n') &&
    Buffer.byteLength(note) <= maxMonitorCheckpointBytes, 'MONITOR_POLICY');
  return { status: 200, body: note };
}
