// Answers add-checkpoint requests of a witness whose state is in an asynchronous store.
// A 200 is returned only after the store has replaced the record that was compared.
// commitAddCheckpoint signs before that write and commitThenSign after it. After a restore of
// the store, call `checkWitnessState` of witness-restore.mjs before the next request.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { cosignatureLine, maxRequestBytes, prepareAddCheckpointBytes, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { readClock } from './clock.mjs';
import { copyBytes } from './tlog-tiles.mjs';

export const maxCommitAttempts = 16;
const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const emptyRoot = createHash('sha256').digest();
const isUint64 = value => typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;
const nativeByteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;

// The store is outside this module, so its record is checked like input. No error has
// the error of the store as its cause: that one can hold the unreleased signature.
// Exported for witness-restore.mjs only.
export async function readRecord(read, origin) {
  try {
    const value = await read(origin);
    if (value === null) return null;
    requireValue(typeof value === 'object' && !utilTypes.isProxy(value), 'ADD_CHECKPOINT_STORE');
    const { origin: stored, size, root: storedRoot, timestamp } = value, root = copyBytes(storedRoot, 32);
    requireValue(stored === origin && isUint64(size) && isUint64(timestamp) && timestamp > 0n && root !== null &&
      (size > 0n || root.equals(emptyRoot)), 'ADD_CHECKPOINT_STORE');
    return { origin, size, root, timestamp };
  } catch { throw failure('ADD_CHECKPOINT_STORE'); }
}

// `store.read(origin)` gives the latest record or null. `store.replace(origin, previous,
// record)` writes `record` if the stored one still has the origin, size, root and timestamp
// of `previous`, or if there is none and `previous` is null. It gives true once the record
// is durable and false if the state is another one. The compare and the write are atomic
// for all processes that use the witness key.
//
// `exchange` runs a request against one state. Its result has a `record` if a write must
// come before the answer. The result is returned after that write, or without one.
// `read` and `replace` are the functions of the store, from methodsOf.
async function commitState(requestBytes, settings, { read, replace }, exchange) {
  const { name, publicKey, logKeys, sign, previousKey, clock, attempts = 4 } = settings ?? {};
  requireValue(typeof clock === 'function' && Number.isInteger(attempts) && attempts >= 1 && attempts <= maxCommitAttempts, 'ADD_CHECKPOINT_POLICY');
  requireValue(!utilTypes.isProxy(requestBytes) && utilTypes.isUint8Array(requestBytes), 'ADD_CHECKPOINT_REQUEST_BYTES');
  const length = Reflect.apply(nativeByteLength, requestBytes, []);
  if (length > maxRequestBytes) {
    const at = readClock(clock);
    requireValue(typeof logKeys === 'function' && typeof sign === 'function' && Number.isSafeInteger(at) && at > 0, 'ADD_CHECKPOINT_POLICY');
    return { answer: { status: 400, body: '' } };
  }
  // The caller can change its buffer while the store works.
  const bytes = copyBytes(requestBytes, length);
  requireValue(bytes !== null, 'ADD_CHECKPOINT_REQUEST_BYTES');
  const run = latest => exchange(bytes, { name, publicKey, at: readClock(clock), logKeys, latest, sign, previousKey });

  // This pass ends where the state is needed, so a request without a valid log signature
  // never reaches the store.
  const stateNeeded = new Error('state needed');
  let origin;
  try { return run(value => { origin = value; throw stateNeeded; }); }
  catch (error) { if (error !== stateNeeded) throw error; }

  for (let attempt = 0; attempt < attempts; attempt++) {
    const previous = await readRecord(read, origin);
    const result = run(() => previous ?? { size: 0n, timestamp: 0n });
    if (!result.record) return result;
    let replaced;
    try { replaced = await replace(origin, previous, result.record); }
    catch { throw failure('ADD_CHECKPOINT_STORE'); }
    if (replaced === true) return result;
    requireValue(replaced === false, 'ADD_CHECKPOINT_STORE');
  }
  throw failure('ADD_CHECKPOINT_BUSY');
}

// Reads each method of the store once and binds it.
function methodsOf(store, names) {
  return Object.fromEntries(names.map(name => {
    const method = store?.[name];
    requireValue(typeof method === 'function', 'ADD_CHECKPOINT_POLICY');
    return [name, method.bind(store)];
  }));
}

// The store gets its own copy of the root.
const stateOf = ({ origin, size, root, timestamp }) => ({ origin, size, root: Buffer.from(root), timestamp });

export async function commitAddCheckpoint(requestBytes, settings, store) {
  const { answer } = await commitState(requestBytes, settings, methodsOf(store, ['read', 'replace']), (bytes, options) => {
    const { record, ...answer } = processAddCheckpointBytes(bytes, options);
    return { answer, record: record && { ...stateOf(record), monitorNote: record.monitorNote } };
  });
  return answer;
}

// Signs only a state that is stored, so every signature that a signer makes is covered by
// the store, also one whose answer is lost. `sign` can return a promise and is called once
// for each key after the write. The state is read again after the last signature, and the
// cosignature is not released if a larger size is stored then. The record for `replace` has
// no `monitorNote`; the note goes to `store.publish(origin, record, monitorNote)`, which
// writes it unless the log has a note of a larger size or a later time. A 200 has
// `noteStored`, true if publish gave true.
export async function commitThenSign(requestBytes, settings, store) {
  const methods = methodsOf(store, ['read', 'replace', 'publish']), { read, publish } = methods;
  const { answer, candidate } = await commitState(requestBytes, settings, methods, (bytes, options) => {
    const prepared = prepareAddCheckpointBytes(bytes, options);
    return prepared.answer ? prepared : { ...prepared, record: stateOf(prepared.candidate.record) };
  });
  if (answer) return answer;
  const { context, signers, retained, record } = candidate;
  let body = '';
  for (const signer of signers) {
    const { sign, input } = signer;
    let signed;
    try { signed = await sign(input); } catch { throw failure('ADD_CHECKPOINT_SIGNER'); }
    body += cosignatureLine(context, signed, signer);
  }
  // Another request can have stored and released a larger size while the signers worked. A
  // state that does not cover the written one is a fault of the store.
  const latest = await readRecord(read, record.origin);
  requireValue(latest !== null && latest.size >= record.size && latest.timestamp >= record.timestamp, 'ADD_CHECKPOINT_STORE');
  if (latest.size > record.size) return { status: 409, body: `${latest.size}\n`, contentType: 'text/x.tlog.size' };
  requireValue(latest.root.equals(record.root), 'ADD_CHECKPOINT_STORE');
  // The stored state covers the signatures, so a fault of the note does not hold them back.
  let noteStored = false;
  try { noteStored = await publish(record.origin, stateOf(record), retained + body) === true; } catch { /* reported by noteStored */ }
  return { status: 200, body, noteStored };
}
